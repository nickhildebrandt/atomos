// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, the keys and tag objects they
//! name, and the one value of each thing every recipe shares ([`BASE`]).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `keys/<file>`, `tags/<file>`, and the line's fixed accounts,
//! `accounts.conf` ([`ACCOUNTS`]) -- and compiled in, so that the line a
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

/// The line's fixed accounts: the one table of the base's accounts and
/// groups (roadmap M24.3), a sysusers.d(5) file laid into every image of
/// the line at [`Accounts::path`], where `systemd-sysusers` reads it. What a
/// recipe's output names as its owner is an account of it, or of a
/// sysusers.d(5) file a recipe installs. The engine reads it, by the one
/// reader of the account formats (`atomos_accounts::sysusers`), when it lays
/// the base: this crate holds the line's data and reads no account format.
pub const ACCOUNTS: Accounts = Accounts {
    path: "/usr/lib/sysusers.d/basic.conf",
    text: include_str!("../data/accounts.conf"),
};

/// The line's fixed accounts, as a file of the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accounts {
    /// Where the image holds it: the path systemd's own `basic.conf`
    /// installs to, which the line's systemd recipe takes over.
    pub path: &'static str,
    /// Its text.
    pub text: &'static str,
}

/// Every image recipe's file, by its name.
const RECIPES: [(&str, &str); 13] = [
    ("brotli", include_str!("../data/recipes/brotli.yaml")),
    ("expat", include_str!("../data/recipes/expat.yaml")),
    ("libbz2-rs", include_str!("../data/recipes/libbz2-rs.yaml")),
    ("libgcrypt", include_str!("../data/recipes/libgcrypt.yaml")),
    ("libpsl", include_str!("../data/recipes/libpsl.yaml")),
    (
        "libseccomp",
        include_str!("../data/recipes/libseccomp.yaml"),
    ),
    ("libtirpc", include_str!("../data/recipes/libtirpc.yaml")),
    ("mpfr", include_str!("../data/recipes/mpfr.yaml")),
    ("openssl", include_str!("../data/recipes/openssl.yaml")),
    ("pcre2", include_str!("../data/recipes/pcre2.yaml")),
    (
        "util-linux-libraries",
        include_str!("../data/recipes/util-linux-libraries.yaml"),
    ),
    ("xz", include_str!("../data/recipes/xz.yaml")),
    ("zlib-rs", include_str!("../data/recipes/zlib-rs.yaml")),
];

/// Every file of a recipe the toolchain builds as its passes, by its name:
/// built only by the toolchain, for no image plan of its own.
const TOOLCHAIN_RECIPES: [(&str, &str); 4] = [
    ("binutils", include_str!("../data/recipes/binutils.yaml")),
    ("gcc", include_str!("../data/recipes/gcc.yaml")),
    ("glibc", include_str!("../data/recipes/glibc.yaml")),
    (
        "linux-headers",
        include_str!("../data/recipes/linux-headers.yaml"),
    ),
];

/// The line's toolchain, as `data/toolchain.yaml` says it.
const TOOLCHAIN: &str = include_str!("../data/toolchain.yaml");

/// Every key the recipes name, by its file's name.
const KEYS: [(&str, &[u8]); 14] = [
    ("binutils.asc", include_bytes!("../data/keys/binutils.asc")),
    ("expat.asc", include_bytes!("../data/keys/expat.asc")),
    ("gcc.asc", include_bytes!("../data/keys/gcc.asc")),
    ("gmp.asc", include_bytes!("../data/keys/gmp.asc")),
    (
        "gnupg-dist-2020.asc",
        include_bytes!("../data/keys/gnupg-dist-2020.asc"),
    ),
    ("libpsl.asc", include_bytes!("../data/keys/libpsl.asc")),
    (
        "libseccomp.asc",
        include_bytes!("../data/keys/libseccomp.asc"),
    ),
    ("linux.asc", include_bytes!("../data/keys/linux.asc")),
    ("mpfr.asc", include_bytes!("../data/keys/mpfr.asc")),
    ("openssl.asc", include_bytes!("../data/keys/openssl.asc")),
    ("pcre2.asc", include_bytes!("../data/keys/pcre2.asc")),
    (
        "util-linux.asc",
        include_bytes!("../data/keys/util-linux.asc"),
    ),
    ("xz.asc", include_bytes!("../data/keys/xz.asc")),
    ("zlib-rs.asc", include_bytes!("../data/keys/zlib-rs.asc")),
];

/// Every tag object the recipes name, by its file's name.
const TAGS: [(&str, &[u8]); 2] = [
    (
        "libbz2-rs-v0.2.8.tag",
        include_bytes!("../data/tags/libbz2-rs-v0.2.8.tag"),
    ),
    (
        "zlib-rs-v0.6.10.tag",
        include_bytes!("../data/tags/zlib-rs-v0.6.10.tag"),
    ),
];

/// The line's toolchain, held to its recipes ([`toolchain_recipes`]):
/// every pass names one of them, of a kind a pass builds, with switches its
/// build spells.
///
/// # Errors
///
/// [`Refused`], where the file is no toolchain or a recipe of it is none;
/// [`Refused::Toolchain`] where a pass cannot be planned.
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

/// Every recipe the toolchain builds, in the order of their names: each
/// only as the passes of [`toolchain()`] place it.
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
        {
            let mut names: Vec<String> = (RECIPES.iter().chain(&TOOLCHAIN_RECIPES))
                .map(|(name, _)| format!("{name}.yaml"))
                .collect();
            names.sort();
            names
        },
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
        let (_, openssl) = RECIPES
            .iter()
            .find(|(name, _)| *name == "openssl")
            .expect("the line's OpenSSL");
        let refused = named(&[("zlib", openssl)]).expect_err("misnamed");
        assert!(
            matches!(&refused, Refused::Misnamed { name, said } if name == "zlib" && said == "openssl"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
