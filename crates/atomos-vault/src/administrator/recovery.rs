// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): made by `atomos init`, printed for
//! a person to keep on paper, never split and never kept in the vault -- yet
//! a recipient of it, so that the vault still opens with every administrator
//! gone, and an admitter, so that a new administrator can be admitted by it.
//! Every use is recorded in the project's file, signed by the key
//! ([`RecoveryUse`]).
//!
//! The key is an Ed25519 key like an administrator's, so that it signs as
//! one does -- OpenSSH's `SSHSIG` -- and the vault is encrypted to it as to
//! one ([`super::recipient`]). What is new is how its private half is kept:
//! not in a file under a passphrase but **printed**, its 32-byte seed in
//! Bech32m (BIP-350), the encoding `age` writes its keys in and Bitcoin its
//! addresses -- a checksum, a BCH code, that finds every mistake of up to
//! four characters for certain and any other but for one chance in about a
//! billion; an alphabet of 32 that leaves out `1`, `b`, `i` and `o`, the
//! characters a hand mistakes for others; one case only. It is printed in
//! upper case, in groups of four, which the reader ignores:
//!
//! ```text
//! ATOMOS-RECOVERY1
//! QPZR Y9X8 GF2T VDW0 S3JN
//! 54KH CE6M UA7L QPZR Y9X8
//! GF2T VDW0 S3JN 54KH CE
//! ```
//!
//! Why Bech32m rather than BIP-39's words or base32 with a digest after it is
//! argued in [decision 0060](../../../../docs/decisions/0060-the-administrators-keys.md).

use atomos_secret::SecretString;

use super::key::ED25519;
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

/// The namespace an administrator's signature acknowledging a use of the
/// recovery key is made for: their word that the use is known, and why it
/// is right.
pub const RECOVERY_ACKNOWLEDGEMENT: &str = "atomos-recovery-acknowledgement";

/// What the printed form starts with, Bech32m's human-readable part: a
/// paper that says what it is.
const HRP: &str = "atomos-recovery";

/// How many characters a group of the printed form has, and how many groups
/// a line.
const GROUP: usize = 4;
const GROUPS: usize = 5;

/// The recovery key, open: what is printed, signs and opens the vault.
#[derive(Debug, Clone)]
pub struct RecoveryKey {
    /// The key, an administrator's kind.
    key: PrivateKey,
}

impl RecoveryKey {
    /// A new key, from the machine's randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self {
            key: PrivateKey::generate()?,
        })
    }

    /// The key as it was printed and typed back: white space anywhere
    /// ignored, upper or lower case but not both.
    ///
    /// # Errors
    ///
    /// [`Error::Printed`], saying what about it is not a recovery key: a
    /// character Bech32 does not use, a checksum that does not hold -- a
    /// character mistyped, left out or added -- or another kind of string.
    pub fn read(printed: &str) -> Result<Self, Error> {
        let compact: String = printed
            .chars()
            .filter(|character| !character.is_ascii_whitespace())
            .collect();
        let compact = SecretString::from(compact);
        let (hrp, data) = bech32m::decoded(compact.expose_secret())?;
        if hrp != HRP {
            return Err(Error::Printed {
                why: format!("it begins {hrp:?}, and a recovery key begins {HRP:?}"),
            });
        }
        let seed = bech32m::bytes(data.expose_secret())?;
        Ok(Self {
            key: PrivateKey::from_seed(seed.expose_secret())?,
        })
    }

    /// The key as it is printed: its human-readable part and separator on a
    /// line, then the rest in groups of four, five to a line, in upper case.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot say the seed.
    pub fn printed(&self) -> Result<SecretString, Error> {
        let seed = self.key.seed()?;
        let encoded =
            SecretString::from(bech32m::encoded(HRP, seed.expose_secret()).to_ascii_uppercase());
        let (head, body) = encoded.expose_secret().split_at(HRP.len() + 1);
        let groups: Vec<&str> = body
            .as_bytes()
            .chunks(GROUP)
            .map(|group| std::str::from_utf8(group).unwrap_or_default())
            .collect();
        let mut lines = vec![head.to_owned()];
        lines.extend(groups.chunks(GROUPS).map(|line| line.join(" ")));
        Ok(SecretString::from(lines.join("\n") + "\n"))
    }

    /// The key itself: what signs and opens the vault.
    #[must_use]
    pub fn key(&self) -> &PrivateKey {
        &self.key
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

/// The recovery key, as the project's file lists it: a record of what the
/// file says, checked there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Its public key.
    pub key: PublicKey,
    /// The day it was made: it admits and opens from then, and never
    /// expires -- a key kept in a safe is not one a person renews.
    pub created: Day,
}

impl Recovery {
    /// What an administrator's signature vouching for the key is over: its
    /// key and its day, one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery key\nkey: {}\ncreated: {}\n",
            self.key, self.created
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
    let digest = atomos_cryptography::digest::sha256(&all);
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
    /// What the administrator's signature is over: every field, one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery rotation\nreplaced: {}\ncreated: {}\nby: {}\non: {}\nuses: {}\n\
             covers: {}\n",
            self.replaced.key,
            self.replaced.created,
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

/// An administrator's acknowledgement of one use of the recovery key: the
/// use, and why it is right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acknowledgement {
    /// The use.
    pub used: RecoveryUse,
    /// Why it is right: one line.
    pub because: String,
}

impl Acknowledgement {
    /// What the administrator's signature is over: the use's fields, and the
    /// reason, one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery acknowledgement\n{}because: {}\n",
            String::from_utf8_lossy(&self.used.fields()),
            self.because
        )
        .into_bytes()
    }

    /// This acknowledgement signed by the holder of `key`, an administrator,
    /// for [`RECOVERY_ACKNOWLEDGEMENT`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn signed_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, RECOVERY_ACKNOWLEDGEMENT, &self.statement())
    }

    /// Whether `signature` is `administrator`'s over this acknowledgement,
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
            (RECOVERY_ACKNOWLEDGEMENT, &self.statement()),
            self.used.on,
        )
    }
}

/// Bech32m (BIP-350, on BIP-173): the encoding, its checksum and the
/// regrouping of bytes into five-bit values. No cryptography: a code that
/// finds mistakes, written to its specification and held to its test
/// vectors.
mod bech32m {
    use atomos_secret::{SecretBox, SecretString};

    use super::{ED25519, Error};

    /// The 32 characters, in the order of their values.
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// What the checksum makes the code's remainder: Bech32m's constant,
    /// which Bech32's 1 was replaced by to close its weakness against a `q`
    /// added or taken away before a final `p`.
    const CONSTANT: u32 = 0x2bc8_30a3;

    /// The generator of the BCH code.
    const GENERATOR: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];

    /// The longest string the code's guarantees hold for, as BIP-173 bounds
    /// it.
    const LONGEST: usize = 90;

    /// How many characters the checksum is.
    const CHECKSUM: usize = 6;

    /// The code's remainder over `values`.
    fn polymod(values: impl Iterator<Item = u8>) -> u32 {
        let mut checksum: u32 = 1;
        for value in values {
            let top = checksum >> 25;
            checksum = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(value);
            for (bit, generator) in GENERATOR.iter().enumerate() {
                if (top >> bit) & 1 == 1 {
                    checksum ^= generator;
                }
            }
        }
        checksum
    }

    /// The human-readable part as the checksum sees it: each character's
    /// high bits, a zero, each character's low bits.
    fn expanded(hrp: &str) -> impl Iterator<Item = u8> + '_ {
        hrp.bytes()
            .map(|byte| byte >> 5)
            .chain([0])
            .chain(hrp.bytes().map(|byte| byte & 31))
    }

    /// `bytes` as five-bit values, the last padded with zero bits.
    pub(super) fn regrouped(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() * 8 / 5 + 1);
        let (mut accumulated, mut bits) = (0u32, 0u32);
        for byte in bytes {
            accumulated = (accumulated << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(u8::try_from((accumulated >> bits) & 31).unwrap_or(0));
            }
        }
        if bits > 0 {
            out.push(u8::try_from((accumulated << (5 - bits)) & 31).unwrap_or(0));
        }
        out
    }

    /// `bytes` encoded under `hrp`, in lower case.
    pub(super) fn encoded(hrp: &str, bytes: &[u8]) -> String {
        let data = regrouped(bytes);
        let remainder = polymod(
            expanded(hrp)
                .chain(data.iter().copied())
                .chain([0; CHECKSUM]),
        ) ^ CONSTANT;
        let checksum = (0..CHECKSUM).map(|index| {
            u8::try_from((remainder >> (5 * (CHECKSUM - 1 - index))) & 31).unwrap_or(0)
        });
        let mut out = format!("{hrp}1");
        out.extend(
            data.iter()
                .copied()
                .chain(checksum)
                .map(|value| char::from(CHARSET[usize::from(value)])),
        );
        out
    }

    /// The human-readable part and the five-bit values of `text`, the
    /// checksum held and taken off.
    pub(super) fn decoded(text: &str) -> Result<(String, SecretBox<[u8]>), Error> {
        let refused = |why: String| Error::Printed { why };
        if text.len() > LONGEST {
            return Err(refused(format!(
                "it is {} characters, and Bech32 is {LONGEST} at most",
                text.len()
            )));
        }
        let upper = text.bytes().any(|byte| byte.is_ascii_uppercase());
        let lower = text.bytes().any(|byte| byte.is_ascii_lowercase());
        if upper && lower {
            return Err(refused(
                "it is written in upper and lower case at once, and is one or the other".to_owned(),
            ));
        }
        let lower = SecretString::from(text.to_ascii_lowercase());
        let Some((hrp, rest)) = lower.expose_secret().rsplit_once('1') else {
            return Err(refused(
                "it has no `1`, which follows the part that says what it is".to_owned(),
            ));
        };
        if hrp.is_empty() || !hrp.bytes().all(|byte| (33..=126).contains(&byte)) {
            return Err(refused(
                "what comes before its last `1` is not the part that says what it is".to_owned(),
            ));
        }
        if rest.len() < CHECKSUM {
            return Err(refused(format!(
                "it ends {} characters after its last `1`, and the checksum alone is \
                 {CHECKSUM}: it was cut short",
                rest.len()
            )));
        }
        let mut values = Vec::with_capacity(rest.len());
        for (index, character) in rest.chars().enumerate() {
            let Some(value) = CHARSET
                .iter()
                .position(|known| char::from(*known) == character)
            else {
                return Err(refused(format!(
                    "its character {character:?}, the {} after its last `1`, is none Bech32 \
                     writes -- it leaves out 1, b, i and o",
                    ordinal(index + 1)
                )));
            };
            values.push(u8::try_from(value).unwrap_or(0));
        }
        if polymod(expanded(hrp).chain(values.iter().copied())) != CONSTANT {
            return Err(refused(
                "its checksum does not hold: a character was mistyped, left out or added -- \
                 compare it with the paper, group by group"
                    .to_owned(),
            ));
        }
        values.truncate(values.len() - CHECKSUM);
        Ok((hrp.to_owned(), SecretBox::from(values.into_boxed_slice())))
    }

    /// The bytes of `values`, five-bit values regrouped into the 32 of a
    /// seed: no more, no fewer, and the padding zero.
    pub(super) fn bytes(values: &[u8]) -> Result<SecretBox<[u8; ED25519]>, Error> {
        let mut seed = SecretBox::new(Box::new([0u8; ED25519]));
        let (mut accumulated, mut bits, mut filled) = (0u32, 0u32, 0usize);
        let refused = || Error::Printed {
            why: format!(
                "it holds {} five-bit values, and a recovery key's {ED25519} bytes are {}",
                values.len(),
                ED25519 * 8 / 5 + 1
            ),
        };
        for value in values {
            accumulated = ((accumulated << 5) | u32::from(*value)) & 0xfff;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                let byte = seed
                    .expose_secret_mut()
                    .get_mut(filled)
                    .ok_or_else(refused)?;
                *byte = u8::try_from((accumulated >> bits) & 0xff).unwrap_or(0);
                filled += 1;
            }
        }
        if filled != ED25519 || bits >= 5 || accumulated & ((1 << bits) - 1) != 0 {
            return Err(refused());
        }
        Ok(seed)
    }

    /// `number` as an ordinal: 1st, 2nd, 3rd, 4th, ... 11th, 21st.
    pub(super) fn ordinal(number: usize) -> String {
        let suffix = match (number % 10, number % 100) {
            (_, 11..=13) => "th",
            (1, _) => "st",
            (2, _) => "nd",
            (3, _) => "rd",
            _ => "th",
        };
        format!("{number}{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::{Acknowledgement, Recovery, RecoveryKey, RecoveryUse, Rotation, covered};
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

    /// Verifies: REQ-VAULT-210. Technique: partition. Oracle: relation.
    #[test]
    fn the_printed_key_reads_back_as_the_same_key() {
        let key = RecoveryKey::generate().expect("a key");
        let printed = key.printed().expect("printed");
        let lines: Vec<&str> = printed.expose_secret().lines().collect();
        assert_eq!(lines[0], "ATOMOS-RECOVERY1");
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(
            lines[1..]
                .iter()
                .all(|line| line.split(' ').all(|group| group.len() <= 4)),
            "{lines:?}"
        );
        let read = RecoveryKey::read(printed.expose_secret()).expect("reads");
        assert_eq!(
            read.public().expect("public"),
            key.public().expect("public")
        );
        // Typed on one line, in lower case, with other spaces.
        let typed = printed
            .expose_secret()
            .replace('\n', "  ")
            .to_ascii_lowercase();
        let read = RecoveryKey::read(&typed).expect("reads");
        assert_eq!(
            read.public().expect("public"),
            key.public().expect("public")
        );
        assert!(format!("{read:?}").contains("SHA256:"));
        assert!(!format!("{read:?}").contains(&lines[1][..4]));
    }

    /// Verifies: REQ-VAULT-210. Technique: exhaustive, partition. Oracle: specification.
    #[test]
    fn a_printed_key_mistyped_anywhere_is_refused_by_its_checksum() {
        let key = RecoveryKey::generate().expect("a key");
        let printed = key.printed().expect("printed");
        let compact: Vec<char> = printed
            .expose_secret()
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        let start = "ATOMOS-RECOVERY1".len();
        // Every character, turned into every other the alphabet has.
        for at in start..compact.len() {
            for other in "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L".chars() {
                if other == compact[at] {
                    continue;
                }
                let mut typed = compact.clone();
                typed[at] = other;
                let typed: String = typed.into_iter().collect();
                assert!(
                    matches!(RecoveryKey::read(&typed), Err(Error::Printed { why }) if why.contains("checksum")),
                    "{at}: {other}"
                );
            }
        }
        // Two neighbours swapped, a character left out, one added.
        for at in start..compact.len() - 1 {
            if compact[at] == compact[at + 1] {
                continue;
            }
            let mut swapped = compact.clone();
            swapped.swap(at, at + 1);
            assert!(RecoveryKey::read(&swapped.iter().collect::<String>()).is_err());
            let mut shorter = compact.clone();
            shorter.remove(at);
            assert!(RecoveryKey::read(&shorter.iter().collect::<String>()).is_err());
            let mut longer = compact.clone();
            longer.insert(at, 'Q');
            assert!(RecoveryKey::read(&longer.iter().collect::<String>()).is_err());
        }
        // A letter the alphabet leaves out, said as such.
        let mut typed = compact.clone();
        typed[start + 3] = 'O';
        let said = RecoveryKey::read(&typed.iter().collect::<String>())
            .expect_err("an O")
            .to_string();
        assert!(said.contains("'o', the 4th after its last `1`"), "{said}");
    }

    /// Verifies: REQ-VAULT-210. Technique: partition. Oracle: specification.
    #[test]
    fn a_string_of_another_kind_is_no_recovery_key() {
        let other = super::bech32m::encoded("age", &[7; 32]);
        let said = RecoveryKey::read(&other).expect_err("age's").to_string();
        assert!(said.contains("begins \"age\""), "{said}");
        let short = super::bech32m::encoded("atomos-recovery", &[7; 16]);
        assert!(matches!(
            RecoveryKey::read(&short),
            Err(Error::Printed { why }) if why.contains("five-bit values")
        ));
    }

    /// Verifies: REQ-VAULT-212. Technique: partition. Oracle: specification.
    #[test]
    fn the_recovery_key_is_vouched_for_by_an_administrator_and_no_one_else() {
        let ada = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("a key");
        let admin = entry("ada", &ada, "2026-12-12", "2027-12-12");
        let key = RecoveryKey::generate().expect("a key");
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
        };
        let said = String::from_utf8(recovery.statement()).expect("text");
        assert_eq!(
            said,
            format!(
                "atomos recovery key\nkey: {}\ncreated: 2026-12-12\n",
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

    /// Verifies: REQ-VAULT-197, REQ-PERM-131. Technique: partition. Oracle: specification.
    #[test]
    fn an_administrator_admitted_by_the_recovery_key_is_said_to_be_and_a_forgery_is_not() {
        let key = RecoveryKey::generate().expect("a key");
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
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

    /// Verifies: REQ-VAULT-213. Technique: partition. Oracle: specification.
    #[test]
    fn a_use_is_recorded_by_the_key_that_was_used_and_on_a_day_it_was_there() {
        let key = RecoveryKey::generate().expect("a key");
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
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
        let other = RecoveryKey::generate().expect("a key");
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

    /// Verifies: REQ-VAULT-213. Technique: partition. Oracle: relation.
    #[test]
    fn a_signature_s_digest_names_it_and_no_other() {
        let key = RecoveryKey::generate().expect("a key");
        let (_, one) = use_of(&key, "bert", "2027-03-01");
        let (_, two) = use_of(&key, "carl", "2027-03-01");
        assert!(one.digest().starts_with("SHA256:"));
        assert_eq!(
            one.digest(),
            Signature::read(&one.to_string()).expect("reads").digest()
        );
        assert_ne!(one.digest(), two.digest());
    }

    /// Verifies: REQ-VAULT-216. Technique: partition. Oracle: specification.
    #[test]
    fn a_replacement_covers_the_uses_it_names_and_is_its_administrator_s() {
        let (old, new) = (
            RecoveryKey::generate().expect("a key"),
            RecoveryKey::generate().expect("a key"),
        );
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
            },
            by: Recovery {
                key: new.public().expect("public"),
                created: "2027-04-01".parse().expect("a day"),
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
        // Her key expired before the replacement: it signed none of it.
        let expired = entry("ada", &ada_key, "2026-01-01", "2027-01-01");
        assert!(matches!(
            rotation.is_signed(&signature, &expired),
            Err(Error::Expired { .. })
        ));
    }

    /// Verifies: REQ-VAULT-214. Technique: partition. Oracle: specification.
    #[test]
    fn an_acknowledgement_is_an_administrator_s_over_the_use_and_its_reason() {
        let key = RecoveryKey::generate().expect("a key");
        let (used, _) = use_of(&key, "bert", "2027-03-01");
        let acknowledged = Acknowledgement {
            used,
            because: "ada lost her key".to_owned(),
        };
        assert_eq!(
            String::from_utf8(acknowledged.statement()).expect("text"),
            "atomos recovery acknowledgement\non: 2027-03-01\nadmitted: bert\nfingerprint: \
             SHA256:abc\nadmission: SHA256:def\nbecause: ada lost her key\n"
        );
        let carl_key = PrivateKey::generate().expect("a key");
        let carl = entry("carl", &carl_key, "2026-12-12", "2027-12-12");
        let signature = acknowledged.signed_by(&carl_key).expect("signed");
        acknowledged.is_signed(&signature, &carl).expect("his");
        let another = Acknowledgement {
            because: "no reason".to_owned(),
            ..acknowledged.clone()
        };
        assert!(matches!(
            another.is_signed(&signature, &carl),
            Err(Error::Signature { .. })
        ));
        let bert_key = PrivateKey::generate().expect("a key");
        assert!(matches!(
            acknowledged.is_signed(&acknowledged.signed_by(&bert_key).expect("signed"), &carl),
            Err(Error::Signer { .. })
        ));
    }

    mod bech32m {
        //! The encoding on its own, held to BIP-350's vectors.

        use super::super::bech32m::{bytes, decoded, encoded, ordinal, regrouped};

        /// Verifies: REQ-VAULT-210. Technique: partition. Oracle: reference (BIP-350's valid
        /// vectors).
        #[test]
        fn every_valid_vector_of_bip_350_decodes_and_encodes_back() {
            for vector in [
                "A1LQFN3A",
                "a1lqfn3a",
                "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
                "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
                "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
                "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
                "?1v759aa",
            ] {
                let (hrp, values) = decoded(vector).expect(vector);
                let lower = vector.to_ascii_lowercase();
                let data = &lower[hrp.len() + 1..lower.len() - 6];
                assert_eq!(data.len(), values.expose_secret().len(), "{vector}");
                // Values that are whole bytes encode back to the vector.
                if values.expose_secret().len() * 5 % 8 == 0 {
                    assert_eq!(encoded(&hrp, &whole(values.expose_secret())), lower);
                }
            }
        }

        /// Five-bit values that are whole bytes, as those bytes.
        fn whole(values: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            let (mut accumulated, mut bits) = (0u32, 0u32);
            for value in values {
                accumulated = ((accumulated << 5) | u32::from(*value)) & 0xfff;
                bits += 5;
                if bits >= 8 {
                    bits -= 8;
                    out.push(u8::try_from((accumulated >> bits) & 0xff).expect("a byte"));
                }
            }
            out
        }

        /// Verifies: REQ-VAULT-210. Technique: syntax. Oracle: reference (BIP-350's invalid
        /// vectors).
        #[test]
        fn what_bip_350_holds_invalid_is_refused_saying_why() {
            for (vector, said) in [
                ("qyrz8wqd2c9m", "has no `1`"),
                ("1qyrz8wqd2c9m", "not the part"),
                (" 1nwldj5", "not the part"),
                ("y1b0jsk6g", "none Bech32 writes"),
                ("lt1igcx5c0", "none Bech32 writes"),
                ("in1muywd", "cut short"),
                ("A1LQfN3A", "upper and lower case"),
                ("a1lqfn3q", "checksum does not hold"),
                (
                    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
                    "90 at most",
                ),
            ] {
                let refused = decoded(vector).expect_err(vector).to_string();
                assert!(refused.contains(said), "{vector}: {refused}");
            }
        }

        /// Verifies: REQ-VAULT-210. Technique: partition, boundary. Oracle: relation.
        #[test]
        fn bytes_regrouped_and_back_are_the_same_bytes() {
            let seed: Vec<u8> = (0..32).map(|byte| byte * 7 + 3).collect();
            let text = encoded("atomos-recovery", &seed);
            assert_eq!(text.len(), "atomos-recovery1".len() + 52 + 6);
            let (hrp, values) = decoded(&text).expect("decodes");
            assert_eq!(hrp, "atomos-recovery");
            assert_eq!(values.expose_secret(), regrouped(&seed).as_slice());
            assert_eq!(
                bytes(values.expose_secret())
                    .expect("bytes")
                    .expose_secret(),
                seed.as_slice()
            );
            // Too few, too many, or padding that is not zero.
            assert!(bytes(&values.expose_secret()[..51]).is_err());
            let mut more = values.expose_secret().to_vec();
            more.extend([0, 0]);
            assert!(bytes(&more).is_err());
            let mut padded = values.expose_secret().to_vec();
            padded[51] |= 1;
            assert!(bytes(&padded).is_err());
            assert!(bytes(&[0; 80]).is_err());
        }

        #[test]
        fn an_ordinal_is_said_as_english_says_it() {
            for (number, said) in [
                (1, "1st"),
                (2, "2nd"),
                (3, "3rd"),
                (4, "4th"),
                (11, "11th"),
                (12, "12th"),
                (13, "13th"),
                (21, "21st"),
                (52, "52nd"),
            ] {
                assert_eq!(ordinal(number), said);
            }
        }
    }

    mod properties {
        //! The printed form against every key, and against what a hand
        //! makes of it (§7: every parser boundary).

        use proptest::prelude::*;

        use super::super::{RecoveryKey, bech32m};
        use crate::administrator::PrivateKey;

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            /// Verifies: REQ-VAULT-210. Technique: property. Oracle: relation.
            #[test]
            fn every_seed_printed_reads_back_as_its_own_key(seed in any::<[u8; 32]>()) {
                let key = RecoveryKey { key: PrivateKey::from_seed(&seed).expect("a key") };
                let printed = key.printed().expect("printed");
                let read = RecoveryKey::read(printed.expose_secret()).expect("reads");
                let again = read.key().seed().expect("seed");
                prop_assert_eq!(again.expose_secret(), &seed);
            }

            /// Verifies: REQ-VAULT-210. Technique: property. Oracle: invariant (every change
            /// refused).
            #[test]
            fn up_to_four_characters_changed_are_always_found(
                seed in any::<[u8; 32]>(),
                places in prop::sample::subsequence((0usize..58).collect::<Vec<_>>(), 1..=4),
                by in prop::collection::vec(1usize..32, 4),
            ) {
                let text = bech32m::encoded("atomos-recovery", &seed);
                let start = "atomos-recovery1".len();
                let charset = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
                let mut typed: Vec<u8> = text.into_bytes();
                for (at, by) in places.into_iter().zip(by) {
                    let place = start + at;
                    let value = charset.iter().position(|known| *known == typed[place]).expect("ours");
                    typed[place] = charset[(value + by) % 32];
                }
                let typed = String::from_utf8(typed).expect("ascii");
                prop_assert!(RecoveryKey::read(&typed).is_err(), "{typed}");
            }

            /// Verifies: REQ-VAULT-210. Technique: property. Oracle: invariant (no panic).
            #[test]
            fn any_text_is_a_recovery_key_or_refused(text in ".{0,100}") {
                let _ = RecoveryKey::read(&text);
            }
        }
    }
}
