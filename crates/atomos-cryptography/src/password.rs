// SPDX-License-Identifier: Apache-2.0

//! A key from a passphrase: Argon2id, the one password derivation atomos
//! has (RFC 9106, [decision 0001](../../../docs/decisions/0001-argon2-parameters.md)),
//! with the floor it refuses to go below, the cost a key is made with
//! today, and the ceiling a cost read from a file may ask for.
//!
//! Moved here from the vault (decision 0074), byte for byte: a passphrase
//! gives the key it gave.

use secrecy::{ExposeSecret as _, SecretBox};

use crate::policy;
use crate::secret::{KEY, Key};

/// The derivation's name, as a PHC string writes it.
pub const PHC_NAME: &str = "argon2id";

/// The one version of Argon2 OpenSSL has, `0x13`, as a PHC string writes
/// it: the policy's ([`policy::PASSWORD`]).
pub const VERSION: u32 = policy::PASSWORD.version;

/// How long a salt is at the least, in bytes: the policy's, RFC 9106's
/// recommended 128 bits.
pub const SALT: usize = policy::PASSWORD.salt;

/// What a key derivation costs.
///
/// Read from where it was recorded, never assumed: that is what lets the
/// cost be raised later without invalidating what was made before the change
/// ([decision 0001](../../../docs/decisions/0001-argon2-parameters.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory, in kibibytes.
    memory: u32,
    /// Passes.
    passes: u32,
    /// Lanes.
    lanes: u32,
}

impl Cost {
    /// RFC 9106's second recommended option, and the floor this project
    /// refuses to go below -- including for values read from a header: the
    /// policy's.
    pub const FLOOR: Self = policy::PASSWORD.floor;

    /// What a key made today is made with: the policy's, 128 MiB (Q-245).
    /// A vault keeps the cost it was made with.
    pub const DEFAULT: Self = policy::PASSWORD.default;

    /// The most a derivation may ask for: the policy's. A header is read
    /// before anything it guards can be checked.
    pub const CEILING: Self = policy::PASSWORD.ceiling;

    /// A cost of `memory` kibibytes, `passes` passes and `lanes` lanes, as
    /// asked: [`derive()`] holds it to the floor and the ceiling.
    #[must_use]
    pub const fn new(memory: u32, passes: u32, lanes: u32) -> Self {
        Self {
            memory,
            passes,
            lanes,
        }
    }

    /// Its memory, in kibibytes.
    #[must_use]
    pub const fn memory(self) -> u32 {
        self.memory
    }

    /// Its passes.
    #[must_use]
    pub const fn passes(self) -> u32 {
        self.passes
    }

    /// Its lanes.
    #[must_use]
    pub const fn lanes(self) -> u32 {
        self.lanes
    }

    /// Whether this is at or above [`Self::FLOOR`] in every parameter.
    #[must_use]
    pub fn is_sound(self) -> bool {
        self.memory >= Self::FLOOR.memory
            && self.passes >= Self::FLOOR.passes
            && self.lanes >= Self::FLOOR.lanes
    }

    /// Whether this is at or below [`Self::CEILING`] in every parameter.
    #[must_use]
    pub fn is_bounded(self) -> bool {
        self.memory <= Self::CEILING.memory
            && self.passes <= Self::CEILING.passes
            && self.lanes <= Self::CEILING.lanes
    }
}

impl std::fmt::Display for Cost {
    /// As the standard says a cost: `m=128 MiB, t=3, p=4`, a memory that is
    /// no whole number of mebibytes in kibibytes.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.memory.is_multiple_of(1024) {
            write!(formatter, "m={} MiB", self.memory / 1024)?;
        } else {
            write!(formatter, "m={} KiB", self.memory)?;
        }
        write!(formatter, ", t={}, p={}", self.passes, self.lanes)
    }
}

/// A salt of [`SALT`] bytes at the least: the one form [`derive()`] takes one
/// in, so that a salt too short to be one cannot reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Salt<'a>(&'a [u8]);

impl<'a> Salt<'a> {
    /// `bytes` as a salt, where they are [`SALT`] at the least.
    ///
    /// # Errors
    ///
    /// [`Error::Unsalted`], where they are fewer.
    pub fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < SALT {
            return Err(Error::Unsalted {
                length: bytes.len(),
            });
        }
        Ok(Self(bytes))
    }
}

/// Why no key was derived.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A salt shorter than [`SALT`].
    #[error("a salt of {length} bytes, where a salt is {SALT} at the least")]
    Unsalted {
        /// How long it was.
        length: usize,
    },
    /// A cost below [`Cost::FLOOR`].
    #[error("a cost below the floor")]
    Weak {
        /// What was asked for.
        asked: Cost,
    },
    /// A cost above [`Cost::CEILING`].
    #[error("a cost above the ceiling")]
    Excessive {
        /// What was asked for.
        asked: Cost,
    },
    /// The derivation refused.
    #[error("the key could not be derived: {why}")]
    Underived {
        /// What OpenSSL said.
        why: crate::Refused,
    },
}

/// The key `passphrase` gives under `salt` at `cost`, once `cost` is held to
/// the floor and then to the ceiling: one refusal each, before any work.
///
/// # Errors
///
/// [`Error::Weak`] below the floor, [`Error::Excessive`] above the ceiling,
/// [`Error::Underived`] where OpenSSL refused.
pub fn derive(passphrase: &SecretBox<str>, cost: Cost, salt: Salt<'_>) -> Result<Key, Error> {
    argon2id(passphrase, cost, salt.0)
}

/// [`derive()`], under any salt: what OpenSSL says to one it will not take.
fn argon2id(passphrase: &SecretBox<str>, cost: Cost, salt: &[u8]) -> Result<Key, Error> {
    if !cost.is_sound() {
        return Err(Error::Weak { asked: cost });
    }
    if !cost.is_bounded() {
        return Err(Error::Excessive { asked: cost });
    }
    // Derived straight into the box: a key made on the stack and moved in
    // leaves a copy behind wherever the move went through. Argon2id version
    // 0x13, OpenSSL's only one; OpenSSL wipes its memory and its copy of the
    // passphrase when it is done. The lanes are computed one after another:
    // threads would need OpenSSL's thread pool set up, a call its Rust
    // binding offers only as `unsafe` code (section 3).
    let mut derived = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        derived = openssl::kdf::argon2id(
            None,
            passphrase.expose_secret().as_bytes(),
            salt,
            None,
            None,
            cost.passes,
            cost.lanes,
            cost.memory,
            key,
        );
    });
    derived.map_err(|why| Error::Underived { why: why.into() })?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use secrecy::{ExposeSecret as _, SecretBox};

    use super::{Cost, Error, SALT, Salt, argon2id, derive};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    #[test]
    fn the_floor_the_default_and_the_ceiling_are_in_order_and_hold_themselves() {
        for cost in [Cost::FLOOR, Cost::DEFAULT, Cost::CEILING] {
            assert!(cost.is_sound() && cost.is_bounded(), "{cost:?}");
        }
        let floor = Cost::FLOOR;
        let below = Cost::new(floor.memory(), floor.passes() - 1, floor.lanes());
        assert!(!below.is_sound());
        let ceiling = Cost::CEILING;
        let above = Cost::new(ceiling.memory(), ceiling.passes(), ceiling.lanes() + 1);
        assert!(!above.is_bounded());
        // As the standard says a cost.
        assert_eq!(Cost::DEFAULT.to_string(), "m=128 MiB, t=3, p=4");
        assert_eq!(Cost::new(1000, 1, 2).to_string(), "m=1000 KiB, t=1, p=2");
    }

    #[test]
    fn the_floor_is_rfc_9106_s_second_recommended_option() {
        // Decision 0001's floor, m = 64 MiB, t = 3, p = 4, written as the RFC
        // writes it rather than read from the policy: a floor lowered there
        // fails here. No key is derived below it, in a test or in a build
        // (the test below), so this is the floor of every cost there is.
        assert_eq!(Cost::FLOOR, Cost::new(64 * 1024, 3, 4));
        assert_eq!(Cost::FLOOR.to_string(), "m=64 MiB, t=3, p=4");
    }

    #[test]
    fn a_cost_outside_the_bounds_is_refused_before_any_work() {
        let salt = Salt::new(&[0; SALT]).expect("a salt");
        let below = Cost::new(1024, Cost::FLOOR.passes(), Cost::FLOOR.lanes());
        assert!(matches!(
            derive(&phrase("p"), below, salt),
            Err(Error::Weak { asked }) if asked == below
        ));
        // Each parameter alone one below the floor, the others at it.
        let floor = Cost::FLOOR;
        for below in [
            Cost::new(floor.memory() - 1, floor.passes(), floor.lanes()),
            Cost::new(floor.memory(), floor.passes() - 1, floor.lanes()),
            Cost::new(floor.memory(), floor.passes(), floor.lanes() - 1),
        ] {
            assert!(matches!(
                derive(&phrase("p"), below, salt),
                Err(Error::Weak { asked }) if asked == below
            ));
        }
        let above = Cost::new(Cost::CEILING.memory(), 31, Cost::CEILING.lanes());
        assert!(matches!(
            derive(&phrase("p"), above, salt),
            Err(Error::Excessive { asked }) if asked == above
        ));
    }

    #[test]
    fn the_key_is_the_one_openssl_s_own_command_derives() {
        // RFC 9106 section 5.3's vector sets a secret and associated data,
        // which this derivation never does; the answer below is what
        // `openssl kdf -keylen 32 -kdfopt pass:password -kdfopt
        // salt:somesaltsomesalt -kdfopt iter:3 -kdfopt lanes:4 -kdfopt
        // memcost:65536 ARGON2ID` says -- the library's command line, not this
        // binding -- so that a change of the arguments' order or of their
        // meaning shows up as another key.
        let salt = Salt::new(b"somesaltsomesalt").expect("a salt");
        let key = derive(&phrase("password"), Cost::FLOOR, salt).expect("a key");
        assert_eq!(
            hex::encode(key.expose_secret()),
            "81db97a7e67a891784a2599bc879f957cb3512d273984bd97d8a18fc59ff01e2"
        );
        let other = derive(&phrase("passwore"), Cost::FLOOR, salt).expect("a key");
        assert_ne!(key.expose_secret(), other.expose_secret());
    }

    #[test]
    fn a_salt_too_short_cannot_be_one_and_openssl_s_refusal_is_said() {
        // Shorter than the policy's salt: no salt at all, and said so.
        let refused = Salt::new(&[0; SALT - 1]).expect_err("refused");
        assert!(matches!(refused, Error::Unsalted { length } if length == SALT - 1));
        assert_eq!(
            refused.to_string(),
            "a salt of 15 bytes, where a salt is 16 at the least"
        );
        // OpenSSL's own refusal -- Argon2 takes a salt of eight bytes at the
        // least -- said as it said it, should the derivation underneath meet
        // one.
        let said = argon2id(&phrase("p"), Cost::FLOOR, b"short")
            .map(|_| ())
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("the key could not be derived: "), "{said}");
    }
}
