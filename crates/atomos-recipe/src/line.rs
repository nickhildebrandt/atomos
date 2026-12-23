// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, the keys and tag objects they
//! name, and the one value of each thing every recipe shares ([`BASE`]).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `keys/<file>`, `tags/<file>` -- and compiled in, so that the line a
//! release builds is the line its atomos carries, keyed with its code.

use atomos_hardware::level::BASELINE;

use super::profile::PROFILE;
use super::toolchain::{self, Toolchain};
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

/// Every image recipe's file, by its name.
const RECIPES: [(&str, &str); 3] = [
    ("openssl", include_str!("../data/recipes/openssl.yaml")),
    (
        "util-linux-libraries",
        include_str!("../data/recipes/util-linux-libraries.yaml"),
    ),
    ("zlib-rs", include_str!("../data/recipes/zlib-rs.yaml")),
];

/// Every file of a recipe the toolchain's bootstrap builds as its passes,
/// by its name: built only by the toolchain, for no image of its own.
const TOOLCHAIN_RECIPES: [(&str, &str); 4] = [
    ("binutils", include_str!("../data/recipes/binutils.yaml")),
    ("gcc", include_str!("../data/recipes/gcc.yaml")),
    ("glibc", include_str!("../data/recipes/glibc.yaml")),
    (
        "linux-headers",
        include_str!("../data/recipes/linux-headers.yaml"),
    ),
];

/// Every key the recipes name, by its file's name.
const KEYS: [(&str, &[u8]); 10] = [
    ("binutils.asc", include_bytes!("../data/keys/binutils.asc")),
    ("gcc.asc", include_bytes!("../data/keys/gcc.asc")),
    ("glibc.asc", include_bytes!("../data/keys/glibc.asc")),
    ("gmp.asc", include_bytes!("../data/keys/gmp.asc")),
    ("linux.asc", include_bytes!("../data/keys/linux.asc")),
    ("mpc.asc", include_bytes!("../data/keys/mpc.asc")),
    ("mpfr.asc", include_bytes!("../data/keys/mpfr.asc")),
    ("openssl.asc", include_bytes!("../data/keys/openssl.asc")),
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

/// The line's toolchain, as `data/toolchain.yaml` says it.
const TOOLCHAIN: &str = include_str!("../data/toolchain.yaml");

/// The line's toolchain, held to its recipes ([`toolchain_recipes`]):
/// every pass names one of them, of a kind a pass builds, with switches its
/// build spells.
///
/// # Errors
///
/// [`Refused`], where the file is no toolchain or a recipe of the line is
/// none; [`Refused::Toolchain`] where a pass cannot be planned.
pub fn toolchain() -> Result<Toolchain, Refused> {
    toolchain::read(TOOLCHAIN, &toolchain_recipes()?)
}

/// Every recipe of the line an image is built from, in the order of their
/// names: never one of the toolchain's, which only its passes build.
///
/// # Errors
///
/// [`Refused`], for the first file that is no recipe, or one whose name is
/// not its file's.
pub fn recipes() -> Result<Vec<Recipe>, Refused> {
    named(&RECIPES)
}

/// Every recipe the toolchain's bootstrap builds, in the order of their
/// names: each only as the passes of [`toolchain()`] place it, never by an
/// image plan of its own.
///
/// # Errors
///
/// [`Refused`], as [`recipes`] says.
pub fn toolchain_recipes() -> Result<Vec<Recipe>, Refused> {
    named(&TOOLCHAIN_RECIPES)
}

/// The recipes `files` -- each its file's name and text -- each held to
/// the name of its file.
fn named(files: &[(&str, &str)]) -> Result<Vec<Recipe>, Refused> {
    files
        .iter()
        .map(|(name, text)| {
            let recipe = read(name, text)?;
            if recipe.name.as_str() == *name {
                Ok(recipe)
            } else {
                Err(Refused::Misnamed {
                    name: (*name).to_owned(),
                    said: recipe.name.to_string(),
                })
            }
        })
        .collect()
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

/// The names of the files of each of the line's three places, as compiled
/// in: what the data directory must hold, no more and no less.
#[must_use]
pub fn files() -> [Vec<String>; 3] {
    [
        RECIPES
            .iter()
            .chain(&TOOLCHAIN_RECIPES)
            .map(|(name, _)| format!("{name}.yaml"))
            .collect(),
        KEYS.iter().map(|(name, _)| (*name).to_owned()).collect(),
        TAGS.iter().map(|(name, _)| (*name).to_owned()).collect(),
    ]
}

#[cfg(test)]
mod tests {
    use super::{RECIPES, Refused, TOOLCHAIN, named, recipes, toolchain_recipes};
    use crate::toolchain::read as held;

    /// Requirement: a recipe is named as its file is, or the line is
    /// refused. Technique: error guessing -- a recipe read under another
    /// file's name. Oracle: the refusal names both.
    #[test]
    fn a_recipe_named_otherwise_than_its_file_is_refused() {
        let (_, openssl) = RECIPES
            .iter()
            .find(|(name, _)| *name == "openssl")
            .expect("the line's openssl");
        let refused = named(&[("zlib", openssl)]).expect_err("misnamed");
        assert!(
            matches!(&refused, Refused::Misnamed { name, said } if name == "zlib" && said == "openssl"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: the toolchain is read and held to the line's recipes,
    /// and a file that is no toolchain, or one whose passes the recipes
    /// cannot build, is refused with what it is (brief M24.5). Technique:
    /// breakers of the line's own file. Oracle: the refusal's text.
    #[test]
    fn a_toolchain_the_line_cannot_build_is_refused() {
        let line = toolchain_recipes().expect("the toolchain's recipes");
        assert!(held(TOOLCHAIN, &line).is_ok());
        // The image recipes build no pass: the toolchain's are its own.
        let images = recipes().expect("the line's recipes");
        assert!(
            atomos_error::said(&held(TOOLCHAIN, &images).expect_err("no pass of them"))
                .contains("pass 1 builds binutils, which is no recipe of the line"),
        );
        let unread = held("stage0: {}\n", &line).expect_err("no toolchain");
        assert!(matches!(&unread, Refused::Read { name, .. } if name == "toolchain"));
        let unknown = held(
            &TOOLCHAIN.replace(
                "  - recipe: binutils\n    place: tools\n",
                "  - recipe: bash\n    place: tools\n",
            ),
            &line,
        )
        .expect_err("no such recipe");
        let said = atomos_error::said(&unknown);
        assert!(
            said.contains("pass 1 builds bash, which is no recipe of the line"),
            "{said}"
        );
    }
}
