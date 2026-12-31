// SPDX-License-Identifier: Apache-2.0

//! An administrator's seed file ([decision
//! 0452](../../../../docs/decisions/0452-the-administrator-s-seed-file.md),
//! roadmap M4.19): 32 random bytes, the one secret an administrator keeps,
//! sealed under their passphrase -- and from it, each by its own label,
//! every key they hold: the composite signing key, the HPKE recipient key
//! and the SSH login key ([`atomos_cryptography::identity`]).
//!
//! The file is three lines of text, its name first, as every format of
//! atomos's names itself and nothing more (CONTRIBUTING §13a):
//!
//! ```text
//! atomos administrator seed
//! $argon2id$v=19$m=131072,t=3,p=4$<salt>
//! <nonce, sealed seed and tag, in base64 without padding>
//! ```
//!
//! The second line is the vault's own header ([decision
//! 0012](../../../../docs/decisions/0012-the-vault-format.md)): Argon2id's
//! cost and salt in PHC form, the one password derivation atomos has, the
//! cost written so that a later one can be raised without making an older
//! file unreadable. The third is the vault's seal, AES-256-GCM-SIV under
//! the key the passphrase derives, bound to the two lines above it: one
//! key derivation and one cipher, the vault's (decision 0074). A wrong
//! passphrase and a file altered anywhere are one refusal, as the seal
//! cannot tell them apart.
//!
//! Reading is two steps, in the order a file from outside is read: the
//! text is held to its form within [`LONGEST`] bytes and its cost to the
//! floor and the ceiling ([`Sealed::read`], which derives nothing and is
//! the fuzzed reader), and only then is the passphrase tried
//! ([`Sealed::open`]). A file asking a dearer derivation than the ceiling
//! is refused before any is run, so that a rewritten file holds nobody's
//! command for hours.

use atomos_cryptography::identity::{self, Identity};
use atomos_cryptography::password::{self, Cost};
use atomos_cryptography::{base64, random, seal};
use atomos_secret::{KEY, Key, SecretBox};

use crate::format;

/// The first line of every seed file: what it is, and no version (§13a).
pub const FIRST_LINE: &str = "atomos administrator seed";

/// The most bytes a seed file is read to: its first line, a header of the
/// ceiling's cost and a long salt, and the sealed seed, with room.
pub const LONGEST: usize = 512;

/// How long the sealed seed is: the seal's nonce, the seed and the tag.
const SEALED: usize = seal::NONCE + KEY + seal::TAG;

/// What line 1 holds.
const FIRST_WHAT: &str = "`atomos administrator seed`";

/// What line 2 holds.
const HEADER_WHAT: &str = "Argon2id's cost and salt as atomos writes them, `$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>`";

/// What line 3 holds.
const SEALED_WHAT: &str = "the sealed seed, 60 bytes in base64 without padding";

/// What the seal binds the seed to, before the file's first two lines: so
/// that no other seal of atomos's is one of a seed.
const SEALED_AS: &[u8] = b"atomos administrator seed sealed\n";

/// Why a seed file was not read, made or opened.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a seed file's form: said at its line.
    #[error("line {line} of the seed file is not what a seed file has there: {what}")]
    Damaged {
        /// Its number, from one.
        line: usize,
        /// What was expected.
        what: &'static str,
    },
    /// Longer than any seed file.
    #[error("a seed file is at most {LONGEST} bytes, and this one is {bytes}: it is not read")]
    Long {
        /// How long it is.
        bytes: usize,
    },
    /// A cost below the floor.
    #[error(
        "the seed file asks Argon2id for m={}, t={}, p={}, below the floor of m={}, t={}, \
         p={}: a seed under it is one a stolen file gives up, so it is refused (decision 0001)",
        asked.memory(), asked.passes(), asked.lanes(),
        Cost::FLOOR.memory(), Cost::FLOOR.passes(), Cost::FLOOR.lanes()
    )]
    Weak {
        /// What the file asks for.
        asked: Cost,
    },
    /// A cost above the ceiling.
    #[error(
        "the seed file asks Argon2id for m={}, t={}, p={}, above the most atomos derives with, \
         m={}, t={}, p={}: it is refused before any derivation runs, so that a rewritten file \
         holds nothing for hours",
        asked.memory(), asked.passes(), asked.lanes(),
        Cost::CEILING.memory(), Cost::CEILING.passes(), Cost::CEILING.lanes()
    )]
    Excessive {
        /// What the file asks for.
        asked: Cost,
    },
    /// The passphrase does not open it, or the file was changed.
    #[error(
        "this passphrase does not open the seed file. Whether the passphrase or the file is \
         wrong, the file cannot tell"
    )]
    Passphrase,
    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },
}

/// An administrator's seed, open: never printed, wiped when it goes.
pub struct Seed(Key);

impl std::fmt::Debug for Seed {
    /// By its name alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Seed")
    }
}

impl Seed {
    /// A new seed, from the generator for what stays secret.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the machine gives no randomness.
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Key::default();
        random::private(seed.expose_secret_mut()).map_err(|unavailable| Error::Unusable {
            what: atomos_error::said(&unavailable),
        })?;
        Ok(Self(seed))
    }

    /// The seed of `bytes`: what a test or a known answer begins with.
    #[must_use]
    pub fn of(bytes: Key) -> Self {
        Self(bytes)
    }

    /// Every key the seed makes.
    ///
    /// # Errors
    ///
    /// [`identity::Unmade`], naming the key that could not be made.
    pub fn identity(&self) -> Result<Identity, identity::Unmade> {
        Identity::from_seed(&self.0)
    }

    /// The seed file of this seed under `passphrase`, its key derived at
    /// `cost` under a fresh salt.
    ///
    /// # Errors
    ///
    /// [`Error::Weak`] or [`Error::Excessive`] for a cost outside the
    /// floor and the ceiling, [`Error::Unusable`] where randomness, the
    /// derivation or the seal fails.
    pub fn written(&self, passphrase: &SecretBox<str>, cost: Cost) -> Result<String, Error> {
        let salt = format::salt().map_err(|error| unusable(&error))?;
        let header = format::header(cost, &salt);
        let key = derived(passphrase, cost, &salt)?;
        let sealed =
            seal::seal(&key, self.0.expose_secret(), &bound(&header)).map_err(|refused| {
                Error::Unusable {
                    what: atomos_error::said(&refused),
                }
            })?;
        Ok(Sealed { header, sealed }.to_string())
    }
}

/// A seed file read and held to its form, its seed still sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The Argon2id header, as written.
    header: String,
    /// The nonce, the sealed seed and the tag.
    sealed: Vec<u8>,
}

impl Sealed {
    /// The file `text` is, held to its form and its cost to the floor and
    /// the ceiling: nothing is derived.
    ///
    /// # Errors
    ///
    /// [`Error::Long`] past [`LONGEST`] bytes, unread; [`Error::Damaged`]
    /// at the first line that is not a seed file's; [`Error::Weak`] and
    /// [`Error::Excessive`] for a cost outside the floor and the ceiling.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.len() > LONGEST {
            return Err(Error::Long { bytes: text.len() });
        }
        let mut lines = text.split_inclusive('\n');
        let mut line = |number: usize, what: &'static str| {
            lines
                .next()
                .and_then(|line| line.strip_suffix('\n'))
                .ok_or(Error::Damaged { line: number, what })
        };
        let first = line(1, FIRST_WHAT)?;
        if first != FIRST_LINE {
            return Err(Error::Damaged {
                line: 1,
                what: FIRST_WHAT,
            });
        }
        let header = line(2, HEADER_WHAT)?;
        let (cost, salt) = format::parameters(header).map_err(|_| Error::Damaged {
            line: 2,
            what: HEADER_WHAT,
        })?;
        // One spelling of a cost and a salt, the one written: a header
        // read in another order or with more after it is not one.
        if format::header(cost, &salt) != header {
            return Err(Error::Damaged {
                line: 2,
                what: HEADER_WHAT,
            });
        }
        bounded(cost)?;
        let sealed = base64::decode_unpadded(line(3, SEALED_WHAT)?)
            .ok()
            .filter(|sealed| sealed.len() == SEALED)
            .ok_or(Error::Damaged {
                line: 3,
                what: SEALED_WHAT,
            })?;
        if lines.next().is_some() {
            return Err(Error::Damaged {
                line: 4,
                what: "nothing: the file ends after the sealed seed",
            });
        }
        Ok(Self {
            header: header.to_owned(),
            sealed,
        })
    }

    /// The seed, opened with `passphrase`.
    ///
    /// # Errors
    ///
    /// [`Error::Passphrase`] where it does not open, and as the derivation
    /// refuses.
    pub fn open(&self, passphrase: &SecretBox<str>) -> Result<Seed, Error> {
        let (cost, salt) = format::parameters(&self.header).map_err(|_| Error::Damaged {
            line: 2,
            what: HEADER_WHAT,
        })?;
        let key = derived(passphrase, cost, &salt)?;
        let opened = seal::unseal(&key, &self.sealed, &bound(&self.header))
            .map_err(|_| Error::Passphrase)?;
        // What opens is the seed whole: `read` held the sealed part to a
        // nonce, a seed and a tag, and the seal keeps its length.
        let mut seed = Key::default();
        for (into, byte) in seed
            .expose_secret_mut()
            .iter_mut()
            .zip(opened.expose_secret())
        {
            *into = *byte;
        }
        Ok(Seed(seed))
    }
}

impl std::fmt::Display for Sealed {
    /// Its three lines, as the file holds them.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{FIRST_LINE}\n{}\n{}\n",
            self.header,
            base64::encode_unpadded(&self.sealed)
        )
    }
}

/// `cost`, where it lies between the floor and the ceiling.
fn bounded(cost: Cost) -> Result<Cost, Error> {
    if !cost.is_sound() {
        return Err(Error::Weak { asked: cost });
    }
    if !cost.is_bounded() {
        return Err(Error::Excessive { asked: cost });
    }
    Ok(cost)
}

/// The key `passphrase` derives at `cost` under `salt`.
fn derived(passphrase: &SecretBox<str>, cost: Cost, salt: &[u8]) -> Result<Key, Error> {
    let cost = bounded(cost)?;
    let salt = password::Salt::new(salt).map_err(|_| Error::Damaged {
        line: 2,
        what: "a salt of 16 bytes or more",
    })?;
    password::derive(passphrase, cost, salt).map_err(|refused| match refused {
        password::Error::Weak { asked } => Error::Weak { asked },
        password::Error::Excessive { asked } => Error::Excessive { asked },
        other => Error::Unusable {
            what: atomos_error::said(&other),
        },
    })
}

/// What the seal binds the seed to: its purpose, the first line and the
/// header.
fn bound(header: &str) -> Vec<u8> {
    [
        SEALED_AS,
        FIRST_LINE.as_bytes(),
        b"\n",
        header.as_bytes(),
        b"\n",
    ]
    .concat()
}

/// A vault refusal of randomness, said as the seed file's.
fn unusable(error: &format::Error) -> Error {
    Error::Unusable {
        what: atomos_error::said(error),
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::password::Cost;
    use atomos_cryptography::seal;
    use atomos_secret::{Key, SecretBox};
    use proptest::prelude::*;

    use super::{Error, FIRST_LINE, LONGEST, Sealed, Seed, bound, derived};
    use crate::format;

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    fn seed(byte: u8) -> Seed {
        Seed::of(SecretBox::new(Box::new([byte; 32])))
    }

    /// A seed file of the seed of `byte` under "a passphrase", at the floor.
    fn written(byte: u8) -> String {
        seed(byte)
            .written(&phrase("a passphrase"), Cost::FLOOR)
            .expect("written")
    }

    /// Verifies: REQ-CRYPTO-152. Technique: state (round trip), syntax.
    /// Oracle: specification -- decision 0452's three lines; the seal
    /// opens with the passphrase it was made under to the seed it sealed.
    #[test]
    fn a_seed_is_written_in_three_lines_and_opens_with_its_passphrase_alone() {
        let text = written(4);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], FIRST_LINE);
        assert!(
            lines[1].starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "{}",
            lines[1]
        );
        assert_eq!(text.len(), text.trim_end().len() + 1);
        let sealed = Sealed::read(&text).expect("it reads");
        assert_eq!(sealed.to_string(), text);
        let opened = sealed.open(&phrase("a passphrase")).expect("it opens");
        assert_eq!(opened.0.expose_secret(), &[4; 32]);
        assert!(matches!(
            sealed.open(&phrase("another passphrase")),
            Err(Error::Passphrase)
        ));
        // A fresh salt and nonce each time: two files of one seed differ.
        assert_ne!(written(4), text);
        assert_eq!(format!("{opened:?}"), "Seed");
        // A new seed is the generator's, another each time.
        let new = Seed::generate().expect("a seed");
        assert_ne!(
            new.0.expose_secret(),
            Seed::generate().expect("a seed").0.expose_secret()
        );
    }

    /// Verifies: REQ-CRYPTO-152. Technique: boundary. Oracle: decision
    /// 0001's floor and ceiling -- a file asking a cost outside them is
    /// refused by the reader, which derives nothing, so that no derivation
    /// of a dearer cost ever runs.
    #[test]
    fn a_cost_outside_the_floor_and_the_ceiling_is_refused_before_any_derivation() {
        let text = written(5);
        let header = text.lines().nth(1).expect("a header").to_owned();
        let (_, salt) = format::parameters(&header).expect("parameters");
        let dearer = Cost::new(Cost::CEILING.memory() + 1, 3, 4);
        let cheaper = Cost::new(Cost::FLOOR.memory() - 1, 3, 4);
        for (cost, refused) in [(dearer, "Excessive"), (cheaper, "Weak")] {
            let rewritten = text.replace(&header, &format::header(cost, &salt));
            let said = match Sealed::read(&rewritten) {
                Err(error @ Error::Excessive { .. }) if refused == "Excessive" => {
                    atomos_error::said(&error)
                }
                Err(error @ Error::Weak { .. }) if refused == "Weak" => atomos_error::said(&error),
                other => panic!("{cost:?} read as {other:?}"),
            };
            assert!(said.contains("Argon2id"), "{said}");
        }
        // The ceiling and the floor themselves are costs a file may ask.
        for cost in [Cost::CEILING, Cost::FLOOR] {
            let rewritten = text.replace(&header, &format::header(cost, &salt));
            Sealed::read(&rewritten).expect("within the bounds");
        }
        assert!(matches!(
            derived(&phrase("p"), dearer, &salt),
            Err(Error::Excessive { .. })
        ));
    }

    /// Verifies: REQ-CRYPTO-152. Technique: partition, boundary. Oracle:
    /// specification -- what is not the three lines as written is refused
    /// at its line, and a file past its bound unread.
    #[test]
    fn what_is_no_seed_file_is_refused_at_its_line() {
        let text = written(6);
        let lines: Vec<&str> = text.lines().collect();
        let header = lines[1];
        let reordered = header.replace("m=65536,t=3,p=4", "t=3,m=65536,p=4");
        let short_salt = format!("{}$AAAA", header.rsplit_once('$').expect("a salt").0);
        for (bad, line) in [
            (String::new(), 1),
            (text.replacen(FIRST_LINE, "atomos administrator key", 1), 1),
            (format!("{FIRST_LINE}\n"), 2),
            (text.replacen(header, "$scrypt$ln=14", 1), 2),
            (text.replacen(header, &reordered, 1), 2),
            (text.replacen(header, &short_salt, 1), 2),
            (format!("{FIRST_LINE}\n{header}\n"), 3),
            (format!("{FIRST_LINE}\n{header}\n{}", lines[2]), 3),
            (format!("{FIRST_LINE}\n{header}\n{}=\n", lines[2]), 3),
            (
                format!(
                    "{FIRST_LINE}\n{header}\n{}\n",
                    &lines[2][..lines[2].len() - 4]
                ),
                3,
            ),
            (format!("{text}\n"), 4),
        ] {
            match Sealed::read(&bad) {
                Err(error @ Error::Damaged { line: at, .. }) => {
                    assert_eq!(at, line, "{bad:?}");
                    let said = atomos_error::said(&error);
                    assert!(said.starts_with(&format!("line {line} ")), "{said}");
                }
                other => panic!("{bad:?} read as {other:?}"),
            }
        }
        let long = format!("{text}{}", " ".repeat(LONGEST + 1 - text.len()));
        assert!(matches!(
            Sealed::read(&long),
            Err(Error::Long { bytes }) if bytes == LONGEST + 1
        ));
    }

    /// Verifies: REQ-VAULT-207. Technique: known answer. Oracle: the
    /// identity's own known answer -- a seed file's seed makes the keys
    /// `atomos_cryptography::identity` makes of those bytes.
    #[test]
    fn a_seed_makes_the_identity_of_its_bytes() {
        let opened = Sealed::read(&written(2))
            .and_then(|sealed| sealed.open(&phrase("a passphrase")))
            .expect("opened");
        let from_file = opened.identity().expect("an identity");
        let direct =
            atomos_cryptography::identity::Identity::from_seed(&SecretBox::new(Box::new([2; 32])))
                .expect("an identity");
        assert_eq!(
            from_file.public().expect("public"),
            direct.public().expect("public")
        );
    }

    /// One seed file and the key its passphrase derives, made once for
    /// every case: Argon2id at the floor costs a tenth of a second.
    fn once() -> (&'static Sealed, Key) {
        static ONCE: std::sync::OnceLock<(Sealed, [u8; 32])> = std::sync::OnceLock::new();
        let (sealed, bytes) = ONCE.get_or_init(|| {
            let sealed = Sealed::read(&written(7)).expect("it reads");
            let (cost, salt) = format::parameters(&sealed.header).expect("parameters");
            let key = derived(&phrase("a passphrase"), cost, &salt).expect("derived");
            (sealed, *key.expose_secret())
        });
        (sealed, SecretBox::new(Box::new(*bytes)))
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-152. Technique: property. Oracle: AEAD
        /// integrity (RFC 8452) -- a sealed seed changed in any bit, cut
        /// short, or read under another header than it was sealed with
        /// opens to nothing.
        #[test]
        fn a_sealed_seed_changed_anywhere_or_cut_short_opens_to_nothing(
            at in any::<prop::sample::Index>(),
            bit in 0u8..8,
            cut in 1usize..60,
        ) {
            let (sealed, key) = once();
            let about = bound(&sealed.header);
            prop_assert!(seal::unseal(&key, &sealed.sealed, &about).is_ok());
            let mut changed = sealed.sealed.clone();
            let place = at.index(changed.len());
            changed[place] ^= 1 << bit;
            prop_assert!(seal::unseal(&key, &changed, &about).is_err());
            let short = &sealed.sealed[..sealed.sealed.len() - cut];
            prop_assert!(seal::unseal(&key, short, &about).is_err());
            let other = bound(&sealed.header.replace("p=4", "p=5"));
            prop_assert!(seal::unseal(&key, &sealed.sealed, &other).is_err());
        }
    }
}
