// SPDX-License-Identifier: Apache-2.0

//! What a version declares of whom its machine trusts and how it brakes
//! (decision 0097): its administrators, in their order, the public half of
//! the project's recovery key, the brake's limits and the entries that keep
//! its workloads' data ([`crate::kept`]) -- written one way, and digested.
//!
//! The lines are the ones an update's manifest signs
//! (`atomos_update::manifest::Manifest::statement`), and their SHA-256 is
//! what the build writes into the image's `os-release`, so into the signed
//! UKI's `.osrel` ([`FIELD`]). The writer holds the manifest's declaration
//! to that digest before the version it brings can start: a declaration
//! that understates what its image carries -- an administrator added, a
//! limit raised, an entry taken out, under a manifest that declares none of
//! them -- is refused
//! before the brake could count it short (decision 0097, amended
//! 2026-12-23).

use std::fmt::Write as _;

use atomos_vault::administrator::{Administrator, PublicKey};

use crate::class::Class;
use crate::kept::Kept;
use crate::limits::Limits;

/// The field of `os-release` the digest is written in: a field of
/// atomos's own, named after it as `os-release(5)` asks of a field the
/// specification does not define.
pub const FIELD: &str = "ATOMOS_DECLARATION_SHA256";

/// A version's declaration, borrowed from wherever it is kept.
#[derive(Debug, Clone, Copy)]
pub struct Declaration<'a> {
    /// The administrators, in the order the image lists them.
    pub administrators: &'a [Administrator],
    /// The public half of the project's recovery key, where it has one.
    pub recovery: Option<&'a PublicKey>,
    /// The brake's limits.
    pub limits: &'a Limits,
    /// The entries the version keeps its workloads' data in.
    pub entries: &'a Kept,
}

impl Declaration<'_> {
    /// Its lines, in their one way of being written: `administrator <name>
    /// <made> <expires> <key>` for each administrator in order, `recovery
    /// <key>` where there is one, `brake <class> ...` for every class, and
    /// `entry <kind> <name>` for each entry kept, in their one order.
    #[must_use]
    pub fn lines(&self) -> String {
        let mut text = String::new();
        for administrator in self.administrators {
            let _ = writeln!(
                text,
                "administrator {} {} {} {}",
                administrator.name, administrator.created, administrator.expires, administrator.key
            );
        }
        if let Some(recovery) = self.recovery {
            let _ = writeln!(text, "recovery {recovery}");
        }
        for class in Class::ALL {
            let _ = writeln!(text, "brake {}", self.limits.line(class));
        }
        for entry in self.entries.entries() {
            let _ = writeln!(text, "entry {entry}");
        }
        text
    }

    /// The SHA-256 of [`Self::lines`].
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        atomos_cryptography::digest::sha256(self.lines().as_bytes())
    }

    /// The line of `os-release` that carries [`Self::digest`]:
    /// `ATOMOS_DECLARATION_SHA256=<hex>`.
    #[must_use]
    pub fn release_line(&self) -> String {
        format!("{FIELD}={}", atomos_hexadecimal::encode(self.digest()))
    }
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{Declaration, FIELD};
    use crate::kept::Kept;
    use crate::limits::Limits;

    fn ada() -> Administrator {
        Administrator {
            name: "ada".to_owned(),
            created: atomos_vault::administrator::Day::at(1_800_000_000),
            expires: atomos_vault::administrator::Day::at(1_830_000_000),
            key: PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key"),
        }
    }

    #[test]
    fn the_lines_name_each_administrator_the_recovery_key_and_every_class() {
        let ada = ada();
        let recovery = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let limits = Limits::default();
        let entries = Kept::of([Kept::read_line(1, "volume search-index").expect("an entry")]);
        let declaration = Declaration {
            administrators: std::slice::from_ref(&ada),
            recovery: Some(&recovery),
            limits: &limits,
            entries: &entries,
        };
        let lines = declaration.lines();
        let mut said = lines.lines();
        assert_eq!(
            said.next(),
            Some(
                format!(
                    "administrator ada {} {} {}",
                    ada.created, ada.expires, ada.key
                )
                .as_str()
            )
        );
        assert_eq!(said.next(), Some(format!("recovery {recovery}").as_str()));
        let brakes: Vec<&str> = said.by_ref().take(crate::class::Class::ALL.len()).collect();
        assert_eq!(brakes.len(), crate::class::Class::ALL.len());
        assert!(brakes.iter().all(|line| line.starts_with("brake ")));
        assert_eq!(said.collect::<Vec<_>>(), ["entry volume search-index"]);
        assert_eq!(
            declaration.release_line(),
            format!(
                "{FIELD}={}",
                atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(lines.as_bytes()))
            )
        );
    }

    /// Each part of a declaration moves its digest: an administrator added,
    /// a recovery key taken away, a limit raised, an entry taken out.
    #[test]
    fn every_part_of_a_declaration_changes_its_digest() {
        let (ada, bea) = (ada(), ada());
        let recovery = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let limits = Limits::default();
        let one = [ada.clone()];
        let two = [ada, bea];
        let entries = Kept::of([Kept::read_line(1, "volume search-index").expect("an entry")]);
        let base = Declaration {
            administrators: &one,
            recovery: Some(&recovery),
            limits: &limits,
            entries: &entries,
        };
        let added = Declaration {
            administrators: &two,
            ..base
        };
        let unrecovered = Declaration {
            recovery: None,
            ..base
        };
        let class = crate::class::Class::ALL[0];
        let line = limits.line(class);
        let mut words: Vec<String> = line.split(' ').map(str::to_owned).collect();
        let hour: u64 = words[1].parse().expect("a count");
        words[1] = (hour + 1).to_string();
        let raised_limits = limits
            .clone()
            .read_line(class, &words.join(" "))
            .expect("a line that reads");
        let raised = Declaration {
            limits: &raised_limits,
            ..base
        };
        let none = Kept::default();
        let taken = Declaration {
            entries: &none,
            ..base
        };
        let digests = [base, added, unrecovered, raised, taken].map(|each| each.digest());
        for (index, digest) in digests.iter().enumerate() {
            assert_eq!(
                digests.iter().filter(|other| *other == digest).count(),
                1,
                "the declaration {index} shares its digest"
            );
        }
    }
}
