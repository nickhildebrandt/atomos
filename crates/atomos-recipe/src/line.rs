// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, the keys and tag objects they
//! name, and the one value of each thing every recipe shares ([`BASE`]).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `finished/<name>.yaml` ([`crate::finished`]), `keys/<file>`,
//! `tags/<file>` -- and compiled in, so that the line a
//! release builds is the line its atomos carries, keyed with its code.

use atomos_hardware::level::BASELINE;

use super::finished::{self, Finished};
use super::profile::PROFILE;
use super::{Layout, Line, Recipe, Refused, read};

/// The base line: the baseline, the build profile and the layout.
pub const BASE: Line = Line {
    baseline: BASELINE,
    profile: PROFILE,
    layout: Layout {
        prefix: "/usr",
        libraries: "/usr/lib",
        configuration: "/etc",
        state: "/var",
        runtime: "/run",
    },
};

/// Every recipe's file, by its name.
const RECIPES: [(&str, &str); 3] = [
    ("openssl", include_str!("../data/recipes/openssl.yaml")),
    (
        "util-linux-libraries",
        include_str!("../data/recipes/util-linux-libraries.yaml"),
    ),
    ("zlib-rs", include_str!("../data/recipes/zlib-rs.yaml")),
];

/// Every finished release's file, by its name.
const FINISHED: [(&str, &str); 3] = [
    (
        "intel-microcode",
        include_str!("../data/finished/intel-microcode.yaml"),
    ),
    (
        "linux-firmware",
        include_str!("../data/finished/linux-firmware.yaml"),
    ),
    ("sof-bin", include_str!("../data/finished/sof-bin.yaml")),
];

/// Every key the recipes, the finished releases and the build's other
/// pinned sources (OpenZFS's, `atomos-modules`' `zfs`) name, by its file's
/// name.
const KEYS: [(&str, &[u8]); 5] = [
    (
        "linux-firmware.asc",
        include_bytes!("../data/keys/linux-firmware.asc"),
    ),
    ("openssl.asc", include_bytes!("../data/keys/openssl.asc")),
    ("openzfs.asc", include_bytes!("../data/keys/openzfs.asc")),
    (
        "util-linux.asc",
        include_bytes!("../data/keys/util-linux.asc"),
    ),
    ("zlib-rs.asc", include_bytes!("../data/keys/zlib-rs.asc")),
];

/// Every tag object the recipes name, by its file's name.
const TAGS: [(&str, &[u8]); 1] = [(
    "zlib-rs-v0.6.10.tag",
    include_bytes!("../data/tags/zlib-rs-v0.6.10.tag"),
)];

/// Every recipe of the line, in the order of their names.
///
/// # Errors
///
/// [`Refused`], for the first file that is no recipe, or one whose name is
/// not its file's.
pub fn recipes() -> Result<Vec<Recipe>, Refused> {
    named(&RECIPES)
}

/// Every finished release of the line, in the order of their names.
///
/// # Errors
///
/// [`Refused`], for the first file that is no finished release, or one
/// whose name is not its file's.
pub fn finished() -> Result<Vec<Finished>, Refused> {
    FINISHED
        .iter()
        .map(|(name, text)| {
            let release = finished::read(name, text)?;
            held_to(name, release.name.as_str())?;
            Ok(release)
        })
        .collect()
}

/// The recipes `files` -- each its file's name and text -- each held to
/// the name of its file.
fn named(files: &[(&str, &str)]) -> Result<Vec<Recipe>, Refused> {
    files
        .iter()
        .map(|(name, text)| {
            let recipe = read(name, text)?;
            held_to(name, recipe.name.as_str())?;
            Ok(recipe)
        })
        .collect()
}

/// Whether a file named `name` names itself so: what it `said`.
fn held_to(name: &str, said: &str) -> Result<(), Refused> {
    if said == name {
        Ok(())
    } else {
        Err(Refused::Misnamed {
            name: name.to_owned(),
            said: said.to_owned(),
        })
    }
}

/// The key carried as `file`, if the line carries it.
#[must_use]
pub fn key(file: &str) -> Option<&'static [u8]> {
    KEYS.iter()
        .find(|(name, _)| *name == file)
        .map(|(_, bytes)| *bytes)
}

/// The tag object carried as `file`, if the line carries it.
#[must_use]
pub fn tag(file: &str) -> Option<&'static [u8]> {
    TAGS.iter()
        .find(|(name, _)| *name == file)
        .map(|(_, bytes)| *bytes)
}

/// The names of the files of each of the line's four places -- recipes,
/// finished releases, keys, tags -- as compiled in: what the data directory
/// must hold, no more and no less.
#[must_use]
pub fn files() -> [Vec<String>; 4] {
    [
        RECIPES
            .iter()
            .map(|(name, _)| format!("{name}.yaml"))
            .collect(),
        FINISHED
            .iter()
            .map(|(name, _)| format!("{name}.yaml"))
            .collect(),
        KEYS.iter().map(|(name, _)| (*name).to_owned()).collect(),
        TAGS.iter().map(|(name, _)| (*name).to_owned()).collect(),
    ]
}

#[cfg(test)]
mod tests {
    use super::{RECIPES, Refused, named};

    /// Requirement: a recipe is named as its file is, or the line is
    /// refused. Technique: error guessing -- a recipe read under another
    /// file's name. Oracle: the refusal names both.
    #[test]
    fn a_recipe_named_otherwise_than_its_file_is_refused() {
        let (_, openssl) = RECIPES[0];
        let refused = named(&[("zlib", openssl)]).expect_err("misnamed");
        assert!(
            matches!(&refused, Refused::Misnamed { name, said } if name == "zlib" && said == "openssl"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
