// SPDX-License-Identifier: Apache-2.0

//! The names a line of the backup's carries, each written one way: a
//! dataset as the machine names it, a machine and a replicated volume by
//! the one grammar of names, a snapshot's or a bookmark's GUID, and a
//! snapshot's signature.

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use atomos_brake::kept::NAME;
use atomos_dns::name::is_name;
use atomos_pool_members::LONGEST_POOL;

/// Text that is not a value of the kind asked for: what was expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected {expected}")]
pub struct Malformed {
    /// What a value of the kind is.
    pub expected: &'static str,
}

/// The longest value a user property of ZFS's holds, in bytes: OpenZFS
/// refuses one of `ZAP_MAXVALUELEN` (8192) bytes or more (`E2BIG`), and a
/// snapshot's signature is kept in one ([`SIGNED`]).
///
/// [`SIGNED`]: atomos_backup_moment::keeping::SIGNED
pub const LONGEST_PROPERTY: usize = 8191;

/// Whether `text` has the shape of a pool's name: the one grammar of names
/// ([`is_name`]), [`LONGEST_POOL`] characters at most -- the shape every
/// pool the configuration lets be named has (Q-370), and so every pool a
/// backup's line may name.
#[must_use]
pub fn is_pool(text: &str) -> bool {
    is_name(text, LONGEST_POOL)
}

/// A dataset of the backup's as the machine names it, in either scope of
/// the endpoint: `<pool>/<dataset>`, a dataset right below the pool's root,
/// each part a name by the one grammar ([`is_name`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dataset {
    /// The pool.
    pool: String,
    /// The dataset's name below the pool's root.
    name: String,
}

impl Dataset {
    /// The pool it is of.
    #[must_use]
    pub fn pool(&self) -> &str {
        &self.pool
    }

    /// Its name below the pool's root.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl FromStr for Dataset {
    type Err = Malformed;

    /// A pool's name, `/`, and a dataset's name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        match text.split_once('/') {
            Some((pool, name)) if is_pool(pool) && is_name(name, NAME) => Ok(Self {
                pool: pool.to_owned(),
                name: name.to_owned(),
            }),
            _ => Err(Malformed {
                expected: "a dataset, <pool>/<dataset>, each a name",
            }),
        }
    }
}

impl fmt::Display for Dataset {
    /// `data/files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.pool, self.name)
    }
}

/// A snapshot's or a bookmark's GUID, as `zfs get -p guid` says it: a
/// whole number of 64 bits in decimal, without a leading zero, and never
/// zero, which ZFS gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid(NonZeroU64);

impl Guid {
    /// The GUID `number` is: none for nought, which ZFS gives nothing.
    #[must_use]
    pub fn new(number: u64) -> Option<Self> {
        NonZeroU64::new(number).map(Self)
    }

    /// The number it is.
    #[must_use]
    pub fn number(self) -> u64 {
        self.0.get()
    }
}

impl FromStr for Guid {
    type Err = Malformed;

    /// Decimal digits, the first of them not `0`, up to 2^64 - 1.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        text.strip_prefix(|first: char| first.is_ascii_digit() && first != '0')
            .filter(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|_| text.parse().ok())
            .map(Self)
            .ok_or(Malformed {
                expected: "a GUID, a whole number from 1 to 18446744073709551615 without a \
                           leading zero",
            })
    }
}

impl fmt::Display for Guid {
    /// `9216473215066402315`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A snapshot's signature as the list carries it and [`SIGNED`] keeps it:
/// the armoured SSHSIG `ssh-keygen -Y sign` makes, its armour's lines taken
/// away and the rest joined -- standard base64, padded, written as it is
/// written again, and short enough for a user property
/// ([`LONGEST_PROPERTY`]). It is the one reading of that value, on the hub
/// and on the machine whose check verifies it (coretech-r85 E-1); whether
/// it is the machine's is the check's to verify, the list only carries it.
///
/// [`SIGNED`]: atomos_backup_moment::keeping::SIGNED
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature(String);

impl FromStr for Signature {
    type Err = Malformed;

    /// Base64 of one or more bytes, as [`atomos_cryptography::base64`]
    /// writes it and reads it alone.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let written = !text.is_empty()
            && text.len() <= LONGEST_PROPERTY
            && atomos_cryptography::base64::decode(text).is_ok();
        if written {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a signature, standard base64 of fewer than 8192 bytes",
            })
        }
    }
}

impl fmt::Display for Signature {
    /// The base64, whole.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A machine of the project as the backup's lines name it: a name by the
/// one grammar of names ([`is_name`]), as its configuration names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Machine(String);

impl FromStr for Machine {
    type Err = Malformed;

    /// A name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if is_name(text, NAME) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a machine, a name",
            })
        }
    }
}

impl fmt::Display for Machine {
    /// `files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A replicated volume as the backup's lines name it (decision 0127): a
/// name by the one grammar of names ([`is_name`]), never a dataset -- the
/// dataset it is on differs from machine to machine, and its copies,
/// signatures and place on the hub are the volume's, wherever it is held.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Volume(String);

impl FromStr for Volume {
    type Err = Malformed;

    /// A name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if is_name(text, NAME) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a volume, a name",
            })
        }
    }
}

impl fmt::Display for Volume {
    /// `forgejo-repositories`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a line of the backup's names: a dataset of a machine's, which
/// names its pool before a `/`, or a replicated volume, which names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Named<D, V> {
    /// A dataset, `<pool>/<dataset>`.
    Dataset(D),
    /// A volume, a name.
    Volume(V),
}

impl Named<Dataset, Volume> {
    /// What `word` names, or, of the kind it would name, the word that
    /// names none.
    pub(crate) fn read(word: &str) -> Result<Self, Named<String, String>> {
        if word.contains('/') {
            word.parse()
                .map(Self::Dataset)
                .map_err(|_| Named::Dataset(word.to_owned()))
        } else {
            word.parse()
                .map(Self::Volume)
                .map_err(|_| Named::Volume(word.to_owned()))
        }
    }
}
