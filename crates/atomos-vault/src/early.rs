// SPDX-License-Identifier: Apache-2.0

//! A machine's early key (Q-399): the key of the datasets its first pool
//! holds for what starts before the vault opens -- the runtime vault's and
//! the journal's.
//!
//! The pool's other datasets are encrypted with keys the vault derives
//! (Q-131, Q-369), which the keyring gives once the vault is open. The
//! runtime vault lives on one of these two datasets and the journal is
//! written to the other before the keyring starts, so neither can wait for
//! the vault: each is encrypted with the early key instead, a key of the
//! machine's own, made with the pool and never in an image. It is kept
//! protected the way the vault opens on that machine and never by the vault:
//! sealed to the TPM where a TPM opens the vault, which is systemd's
//! (`systemd-creds`), and otherwise sealed here, under the passphrase that
//! opens the vault -- the one a person types, or the one the hypervisor
//! hands over -- derived as the vault derives its own key from it, under a
//! salt of its own.
//!
//! ```text
//! atomos-early-key $argon2id$v=19$m=131072,t=3,p=4$c29tZSBzYWx0 9qL…
//! ```
//!
//! One line, which a ZFS property holds: what it is, the header that says
//! how the key it is sealed with is derived from the passphrase, and the
//! early key sealed with that key against the two before it.

use atomos_cryptography::password::Cost;
use atomos_cryptography::{random, seal};
use atomos_secret::SecretBox;

use crate::format::{self, Error};

/// How long the early key is: the raw key `aes-256-gcm` takes, as ZFS reads
/// one (`keyformat=raw`).
pub const EARLY_KEY: usize = 32;

/// What a sealed early key starts with: what it is, as a vault's first line
/// says what that is. No version (§13a).
const MAGIC: &str = "atomos-early-key";

/// A machine's early key: never printed, and wiped when it goes.
pub struct EarlyKey(SecretBox<[u8; EARLY_KEY]>);

impl std::fmt::Debug for EarlyKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EarlyKey")
    }
}

impl EarlyKey {
    /// A key nobody has seen: what the machine or its installer makes with
    /// the pool.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness.
    pub fn create() -> Result<Self, Error> {
        let mut made = Ok(());
        let key = SecretBox::init_with_mut(|key: &mut [u8; EARLY_KEY]| {
            made = random::private(key);
        });
        made?;
        Ok(Self(key))
    }

    /// The key itself, as ZFS is handed it: read, as every secret is, by
    /// naming it (decision 0156).
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; EARLY_KEY] {
        self.0.expose_secret()
    }

    /// The key sealed under `passphrase`, derived at `cost` under a salt of
    /// its own: the one line kept beside the pool.
    ///
    /// # Errors
    ///
    /// [`Error::Weak`] or [`Error::Excessive`] for a cost outside what a
    /// vault may be made with; [`Error::Unusable`] if the machine cannot
    /// produce randomness or derive a key.
    pub fn sealed(&self, passphrase: &SecretBox<str>, cost: Cost) -> Result<String, Error> {
        let header = format::header(cost, &format::salt()?);
        let wrapping = format::derive(passphrase, &header)?;
        let sealed = seal::seal(
            &wrapping,
            self.0.expose_secret().as_slice(),
            bound(&header).as_bytes(),
        )?;
        Ok(format!(
            "{MAGIC} {header} {}",
            format::base64::encode(&sealed)
        ))
    }

    /// The key `sealed` holds, opened with `passphrase`: what is read is held
    /// to the line [`Self::sealed`] writes before anything is derived, and
    /// to its seal after.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for a line that is no sealed early key;
    /// [`Error::Weak`] or [`Error::Excessive`] for a header that asks for a
    /// derivation nobody should accept; [`Error::Passphrase`] where the
    /// passphrase does not open it -- or where the line was changed, which
    /// nothing here can tell apart.
    pub fn open(sealed: &str, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let damaged = |what: &str| Error::Damaged {
            what: format!("the early key {what}"),
        };
        let mut parts = sealed.split(' ');
        if parts.next() != Some(MAGIC) {
            return Err(damaged(&format!("does not start with {MAGIC:?}")));
        }
        let (Some(header), Some(body), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(damaged("is not its three parts, apart by spaces"));
        };
        let body = format::base64::decode(body).ok_or_else(|| damaged("is not base64"))?;
        let wrapping = format::derive(passphrase, header)?;
        let opened = seal::unseal(&wrapping, &body, bound(header).as_bytes())
            .map_err(|seal::Shut| Error::Passphrase)?;
        if opened.expose_secret().len() != EARLY_KEY {
            return Err(damaged("is not the size the key is"));
        }
        Ok(Self(SecretBox::init_with_mut(
            |key: &mut [u8; EARLY_KEY]| {
                key.copy_from_slice(opened.expose_secret());
            },
        )))
    }
}

/// What the sealed key is bound to: what it is and the header it sits under,
/// so that a header edited to a cheaper derivation, or a key sealed as
/// something else, does not open as this.
fn bound(header: &str) -> String {
    format!("{MAGIC} {header}")
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::password::Cost;
    use atomos_secret::SecretBox;

    use super::{EARLY_KEY, EarlyKey};
    use crate::Error;

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(text.into())
    }

    /// A cost at the floor: the tests derive often.
    const CHEAP: Cost = Cost::FLOOR;

    #[test]
    fn a_sealed_early_key_opens_with_its_passphrase_as_the_key_it_was() {
        let key = EarlyKey::create().expect("a key");
        let sealed = key.sealed(&phrase("correct horse"), CHEAP).expect("sealed");
        assert!(sealed.starts_with("atomos-early-key $argon2id$v=19$m=65536,t=3,p=4$"));
        assert_eq!(sealed.lines().count(), 1, "{sealed}");
        assert!(!sealed.contains('\t'));
        let opened = EarlyKey::open(&sealed, &phrase("correct horse")).expect("opened");
        assert_eq!(opened.expose_secret(), key.expose_secret());
        assert_eq!(opened.expose_secret().len(), EARLY_KEY);
        // Printed, it says what it is and nothing of the key.
        assert_eq!(format!("{opened:?}"), "EarlyKey");
    }

    #[test]
    fn another_passphrase_does_not_open_it_and_two_keys_are_two() {
        let key = EarlyKey::create().expect("a key");
        let sealed = key.sealed(&phrase("correct horse"), CHEAP).expect("sealed");
        assert!(matches!(
            EarlyKey::open(&sealed, &phrase("battery staple")),
            Err(Error::Passphrase)
        ));
        assert_ne!(
            EarlyKey::create().expect("a key").expose_secret(),
            key.expose_secret()
        );
        // Sealed twice, the same key is two lines: a salt and a nonce of
        // their own each time.
        assert_ne!(
            key.sealed(&phrase("correct horse"), CHEAP).expect("sealed"),
            sealed
        );
    }

    #[test]
    fn a_line_changed_anywhere_does_not_open() {
        let key = EarlyKey::create().expect("a key");
        let sealed = key.sealed(&phrase("p"), CHEAP).expect("sealed");
        let (magic, rest) = sealed.split_once(' ').expect("parts");
        let (header, body) = rest.split_once(' ').expect("parts");
        // A cheaper derivation asked for, at the floor and above it: the key
        // derived is another, and opens nothing.
        let dearer = header.replace("t=3", "t=4");
        assert!(matches!(
            EarlyKey::open(&format!("{magic} {dearer} {body}"), &phrase("p")),
            Err(Error::Passphrase)
        ));
        // Below the floor, refused before anything is derived.
        let weak = header.replace("t=3", "t=1");
        assert!(matches!(
            EarlyKey::open(&format!("{magic} {weak} {body}"), &phrase("p")),
            Err(Error::Weak { .. })
        ));
        // A byte of the sealed key changed.
        let mut changed = body.to_owned();
        let last = changed.pop().expect("a character");
        changed.push(if last == 'A' { 'B' } else { 'A' });
        assert!(matches!(
            EarlyKey::open(&format!("{magic} {header} {changed}"), &phrase("p")),
            Err(Error::Passphrase | Error::Damaged { .. })
        ));
    }

    #[test]
    fn what_is_not_a_sealed_early_key_says_so_before_anything_is_derived() {
        for (line, said) in [
            ("", "does not start with"),
            ("atomos vault", "does not start with"),
            ("atomos-early-key", "three parts"),
            ("atomos-early-key $argon2id", "three parts"),
            ("atomos-early-key a b c", "three parts"),
            (
                "atomos-early-key $argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA !!",
                "base64",
            ),
        ] {
            let Err(Error::Damaged { what }) = EarlyKey::open(line, &phrase("p")) else {
                panic!("{line:?} was read");
            };
            assert!(what.contains(said), "{line:?}: {what}");
        }
        // A header that is none is the header's own refusal.
        assert!(matches!(
            EarlyKey::open("atomos-early-key $scrypt AAAA", &phrase("p")),
            Err(Error::Damaged { .. })
        ));
    }

    #[test]
    fn a_sealed_secret_of_another_length_is_no_early_key() {
        // Sealed as the early key is, but sixteen bytes: what was sealed is
        // held to the key's length after it opens.
        let header = crate::format::header(CHEAP, &[7; 16]);
        let wrapping = crate::format::derive(&phrase("p"), &header).expect("derived");
        let sealed =
            atomos_cryptography::seal::seal(&wrapping, &[1; 16], super::bound(&header).as_bytes())
                .expect("sealed");
        let line = format!(
            "atomos-early-key {header} {}",
            crate::format::base64::encode(&sealed)
        );
        let Err(Error::Damaged { what }) = EarlyKey::open(&line, &phrase("p")) else {
            panic!("a key of sixteen bytes was read");
        };
        assert!(what.contains("size"), "{what}");
    }

    #[test]
    fn a_cost_outside_the_vault_s_bounds_seals_nothing() {
        let key = EarlyKey::create().expect("a key");
        let weak = Cost::new(Cost::FLOOR.memory(), 1, Cost::FLOOR.lanes());
        assert!(matches!(
            key.sealed(&phrase("p"), weak),
            Err(Error::Weak { .. })
        ));
        let excessive = Cost::new(
            Cost::FLOOR.memory(),
            Cost::CEILING.passes() + 1,
            Cost::FLOOR.lanes(),
        );
        assert!(matches!(
            key.sealed(&phrase("p"), excessive),
            Err(Error::Excessive { .. })
        ));
    }

    proptest::proptest! {
        /// Whatever the line says, it is refused before a key is derived
        /// unless it starts as a sealed early key does.
        #[test]
        fn any_line_is_read_or_refused(line in "[ -~]{0,120}") {
            if !line.starts_with("atomos-early-key ") {
                let refused = matches!(
                    EarlyKey::open(&line, &phrase("p")),
                    Err(Error::Damaged { .. })
                );
                proptest::prop_assert!(refused, "{line:?} was not refused");
            }
        }
    }
}
