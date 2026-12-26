// SPDX-License-Identifier: Apache-2.0

//! The project's layout: in which file, and where in it, each key is
//! written (decision 0282, amended 2026-12-25; the owner's word of
//! 2026-12-22 20:23: what is global stands once in the project, what is
//! specific to one build in the image file).
//!
//! Every key has exactly one **home** (Q-518, the rulebook's S-FILE-2): the
//! project file's top, a site, a machine's entry, or an image file. The
//! homes are the reader's own types -- [`Project`], [`Site`], [`Entry`] and
//! [`ImageFile`] -- and nothing else: the keys of a home are the fields its
//! type reads, as serde's derive lists them, so no list kept by hand can
//! drift from what is read. A key written in a home that is not its own is
//! refused at its line as a key that block does not take, and the refusal
//! names the home that takes it ([`elsewhere`]) -- never read where it was
//! written, as nothing is translated before atomos 1.0 (decision 0082).
//!
//! A word some homes share names one noun in each, by the rulebook's
//! S-WORD-6 or as the key of the file it is in -- `networks`, declared in
//! the project and attached in an image file; `description`, `variables`,
//! `acknowledge` and `tests`, each of the file that writes it -- and is no
//! key in a wrong home.

use std::sync::OnceLock;

use serde::de::DeserializeOwned;

use crate::project::{Entry, ImageFile, Project, Site};

/// A home of keys: a block of the project's files that a key is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Home {
    /// The project file's top, `atomos.project.yaml`: what holds for every
    /// image of the project, written once.
    Project,
    /// A site, an entry of the project file's `sites`: a fact of the place.
    Site,
    /// A machine's entry, in the project file's `machines`: where the
    /// machine stands and how many there are.
    Entry,
    /// An image file, `<name>.atomos.yaml`: what one build is and does.
    Image,
}

impl Home {
    /// Every home, in the order a refusal names them.
    pub const ALL: [Self; 4] = [Self::Project, Self::Site, Self::Entry, Self::Image];

    /// The keys written in it: the fields its type reads, as serde's derive
    /// lists them -- the keys that left the language among them, which
    /// [`crate::schema::removed`] refuses where they are written.
    #[must_use]
    pub fn keys(self) -> &'static [&'static str] {
        static KEYS: OnceLock<[&'static [&'static str]; 4]> = OnceLock::new();
        let [project, site, entry, image] = KEYS.get_or_init(|| {
            [
                fields::<Project>(),
                fields::<Site>(),
                fields::<Entry>(),
                fields::<ImageFile>(),
            ]
        });
        match self {
            Self::Project => project,
            Self::Site => site,
            Self::Entry => entry,
            Self::Image => image,
        }
    }

    /// Where it is, as a refusal says it.
    #[must_use]
    pub const fn place(self) -> &'static str {
        match self {
            Self::Project => "at the top of the project file, `atomos.project.yaml`",
            Self::Site => "on a site, an entry of the project file's `sites`",
            Self::Entry => "on a machine's entry, in the project file's `machines`",
            Self::Image => "in an image file, `<name>.atomos.yaml`",
        }
    }
}

/// The key the reader is handed to learn which keys a type reads: one no
/// type has, as no key is written with a hyphen (the rulebook's S-WORD-7).
const PROBE: &str = "layout-probe: 0\n";

/// The keys the type `T` reads: what its reader offers when it is handed
/// one it does not -- every type of a home refuses a key it does not know.
/// None, for a type that reads any key.
fn fields<T: DeserializeOwned>() -> &'static [&'static str] {
    match atomos_yaml::read::<T>(PROBE)
        .err()
        .as_ref()
        .map(atomos_yaml::Error::kind)
    {
        Some(atomos_yaml::Kind::UnknownField { expected, .. }) => expected,
        _ => &[],
    }
}

/// Where `field` is written, where a block refused it as a key it does not
/// take -- a home's, or a block inside one, as an image's `dns` refuses the
/// project's `allowances`: every home whose top takes it as a key of the
/// language, said with why it is not read where it was written. Derived
/// from the homes' types alone, never from a list of keys that moved. None
/// where no home takes the key.
#[must_use]
pub fn elsewhere(field: &str) -> Option<String> {
    let homes: Vec<&str> = Home::ALL
        .into_iter()
        .filter(|home| {
            home.keys().contains(&field) && !crate::schema::removed::is_removed(field, home.keys())
        })
        .map(Home::place)
        .collect();
    (!homes.is_empty()).then(|| {
        format!(
            "`{field}` is written {}: a key is read in its home alone (decision 0282, the \
             layout), never where else it is written (decision 0082)",
            homes.join(", or ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{Home, ImageFile, elsewhere, fields};

    /// A type that takes any key refuses none, and so says no keys.
    ///
    /// Verifies: S-FILE-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_type_that_reads_any_key_has_no_keys_of_its_own() {
        assert_eq!(fields::<serde::de::IgnoredAny>(), [""; 0]);
    }

    /// Each home reads keys of its own type's, and no two homes read the
    /// same set: the image file's are those `ImageFile` reads.
    ///
    /// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
    #[test]
    fn each_home_reads_the_keys_of_its_type() {
        assert_eq!(Home::Image.keys(), fields::<ImageFile>());
        for (index, home) in Home::ALL.into_iter().enumerate() {
            assert!(!home.keys().is_empty(), "{home:?}");
            for other in &Home::ALL[index + 1..] {
                assert_ne!(home.keys(), other.keys(), "{home:?} and {other:?}");
            }
        }
    }

    /// A key of a home's top written in a block inside another names its
    /// home, as written at another home's top.
    ///
    /// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_refused_inside_a_block_names_its_home() {
        let said = elsewhere("allowances").unwrap_or_default();
        assert!(said.contains(Home::Project.place()), "{said}");
        assert!(!said.contains(Home::Image.place()), "{said}");
    }

    /// A key no home takes names no home: a misspelling is the reader's.
    ///
    /// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_no_home_takes_is_said_nowhere() {
        assert_eq!(elsewhere("hostnam"), None);
    }

    /// A key two homes take names both where a third writes it.
    ///
    /// Verifies: S-FILE-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_of_several_homes_names_each() {
        let said = elsewhere("name").unwrap_or_default();
        for home in [Home::Project, Home::Site, Home::Entry] {
            assert!(said.contains(home.place()), "{said}");
        }
    }
}
