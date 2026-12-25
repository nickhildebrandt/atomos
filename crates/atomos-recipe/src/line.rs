// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, the keys and tag objects they
//! name, and the one value of each thing every recipe shares ([`BASE`]).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `finished/<name>.yaml` ([`crate::finished`]), `keys/<file>` and
//! `tags/<file>` -- and compiled in, so that the line a
//! release builds is the line its atomos carries, keyed with its code.
//!
//! The line's accounts are no file of its own: they are what the
//! sysusers.d(5) files its recipes install declare -- systemd's
//! `basic.conf` first, with every id its build switches fix (the systemd
//! recipe's `<group>-gid`, [decision 0026] as amended) -- read by the engine
//! when it lays the base.
//!
//! [decision 0026]: ../../../docs/decisions/0026-the-accounts-debian-makes.md

use atomos_hardware::level::BASELINE;

use super::finished::{self, Finished};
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
const RECIPES: [(&str, &str); 16] = [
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
    ("mpc", include_str!("../data/recipes/mpc.yaml")),
    ("mpfr", include_str!("../data/recipes/mpfr.yaml")),
    ("nghttp2", include_str!("../data/recipes/nghttp2.yaml")),
    ("openssl", include_str!("../data/recipes/openssl.yaml")),
    ("pcre2", include_str!("../data/recipes/pcre2.yaml")),
    ("systemd", include_str!("../data/recipes/systemd.yaml")),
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
const KEYS: [(&str, &[u8]); 17] = [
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
    (
        "linux-firmware.asc",
        include_bytes!("../data/keys/linux-firmware.asc"),
    ),
    ("linux.asc", include_bytes!("../data/keys/linux.asc")),
    ("mpfr.asc", include_bytes!("../data/keys/mpfr.asc")),
    ("openssl.asc", include_bytes!("../data/keys/openssl.asc")),
    ("openzfs.asc", include_bytes!("../data/keys/openzfs.asc")),
    ("pcre2.asc", include_bytes!("../data/keys/pcre2.asc")),
    ("systemd.asc", include_bytes!("../data/keys/systemd.asc")),
    (
        "util-linux.asc",
        include_bytes!("../data/keys/util-linux.asc"),
    ),
    ("xz.asc", include_bytes!("../data/keys/xz.asc")),
    ("zlib-rs.asc", include_bytes!("../data/keys/zlib-rs.asc")),
];

/// Every tag object the recipes name, by its file's name.
const TAGS: [(&str, &[u8]); 3] = [
    (
        "libbz2-rs-v0.2.8.tag",
        include_bytes!("../data/tags/libbz2-rs-v0.2.8.tag"),
    ),
    (
        "systemd-v263.tag",
        include_bytes!("../data/tags/systemd-v263.tag"),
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
        {
            let mut names: Vec<String> = (RECIPES.iter().chain(&TOOLCHAIN_RECIPES))
                .map(|(name, _)| format!("{name}.yaml"))
                .collect();
            names.sort();
            names
        },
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
