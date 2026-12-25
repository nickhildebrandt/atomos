// SPDX-License-Identifier: Apache-2.0

//! The base line's definition: its recipes, the keys and tag objects they
//! name, and the one value of each thing every recipe shares ([`BASE`]).
//!
//! The files are in this crate's `data/` -- `recipes/<name>.yaml`,
//! `keys/<file>`, `tags/<file>`, and the line's fixed accounts,
//! `accounts.conf` ([`ACCOUNTS`]) -- and compiled in, so that the line a
//! release builds is the line its atomos carries, keyed with its code.

use atomos_graph::{Builder, Relation, Strength};
use atomos_hardware::level::BASELINE;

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

/// Every recipe's file, by its name.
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

/// Every key the recipes name, by its file's name.
const KEYS: [(&str, &[u8]); 10] = [
    ("expat.asc", include_bytes!("../data/keys/expat.asc")),
    (
        "gnupg-dist-2020.asc",
        include_bytes!("../data/keys/gnupg-dist-2020.asc"),
    ),
    ("libpsl.asc", include_bytes!("../data/keys/libpsl.asc")),
    (
        "libseccomp.asc",
        include_bytes!("../data/keys/libseccomp.asc"),
    ),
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

/// Every recipe of the line, in the order of their names.
///
/// # Errors
///
/// [`Refused`], for the first file that is no recipe, or one whose name is
/// not its file's.
pub fn recipes() -> Result<Vec<Recipe>, Refused> {
    named(&RECIPES)
}

/// The recipes `files` -- each its file's name and text -- each held to
/// the name of its file, and their inputs to the line ([`built_in_order`]).
fn named(files: &[(&str, &str)]) -> Result<Vec<Recipe>, Refused> {
    let recipes = files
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
        .collect::<Result<Vec<Recipe>, Refused>>()?;
    built_in_order(&recipes)?;
    Ok(recipes)
}

/// Whether every input of `recipes` is a recipe of theirs, and they can be
/// built each after its inputs -- no recipe built, through its inputs, from
/// itself -- as the one dependency model's engine orders them (decision
/// 0159).
///
/// # Errors
///
/// [`Refused::Unlined`] for an input that names no recipe of the line,
/// [`Refused::Cyclic`] for inputs that make a cycle, each cycle named.
fn built_in_order(recipes: &[Recipe]) -> Result<(), Refused> {
    let mut graph = Builder::<String, &'static str>::new();
    for recipe in recipes {
        graph.node(recipe.name.to_string());
    }
    for recipe in recipes {
        for input in &recipe.inputs {
            graph.edge(
                recipe.name.to_string(),
                Relation::Requires(Strength::Hard),
                input.recipe.to_string(),
                input.used.word(),
            );
        }
    }
    // The engine refuses an edge to a node it was not given: an input
    // that is no recipe of the line.
    let graph = graph.build().map_err(Refused::Unlined)?;
    graph.order(|_| true).map(|_| ()).map_err(|cyclic| {
        let ways = cyclic.cycles.iter().map(|cycle| {
            let steps: Vec<String> = cycle.path.iter().map(ToString::to_string).collect();
            steps.join(", ")
        });
        Refused::Cyclic(ways.collect())
    })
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

    /// Requirement: the line is read whole through the one reader, and a
    /// recipe it refuses stops it, named by its file and the field (QA's
    /// ask; the recipes' test of the line reads the repository's recipes
    /// so in every run of the crate's tests). Technique: error guessing -- the
    /// line's files with a field no recipe has written into two of them.
    /// Oracle: the refusal names the first file in the line's order and the
    /// field.
    #[test]
    fn the_first_recipe_the_line_refuses_stops_it_named_by_its_file_and_field() {
        let expat = with("expat", "colour: blue\n");
        let xz = with("xz", "flavour: sweet\n");
        let refused = named(&[("expat", &expat), ("xz", &xz)]).expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            matches!(&refused, Refused::Read { name, .. } if name == "expat"),
            "{said}"
        );
        assert!(said.contains("expat") && said.contains("colour"), "{said}");
        assert!(!said.contains("flavour"), "{said}");
    }

    /// The line's recipe `name`, as its file is written, with `more` after.
    fn with(name: &str, more: &str) -> String {
        let (_, text) = RECIPES
            .iter()
            .find(|(each, _)| *each == name)
            .expect("the line's recipe");
        format!("{text}{more}")
    }

    /// Verifies: REQ-BUILD-704. Technique: partition -- inputs that the
    /// line holds in an order, one it does not hold, and two that make a
    /// cycle. Oracle: the one dependency model's engine (decision 0159):
    /// an edge to no node of the graph is refused, a cycle named.
    #[test]
    fn a_line_s_inputs_are_its_own_recipes_each_built_after_what_it_is_built_from() {
        let link = |name: &str| format!("inputs:\n  - link: {name}\n    verified_in: [a:1]\n");
        let xz = with("xz", &link("expat"));
        let expat = with("expat", "");
        let read = named(&[("xz", &xz), ("expat", &expat)]).expect("a line");
        assert_eq!(read.len(), 2);
        let refused = named(&[("xz", &with("xz", &link("zstd")))]).expect_err("unlined");
        assert!(
            matches!(&refused, Refused::Unlined(_))
                && atomos_error::said(&refused).contains("zstd"),
            "{}",
            atomos_error::said(&refused)
        );
        let circular = with("expat", &link("xz"));
        let refused = named(&[("xz", &xz), ("expat", &circular)]).expect_err("a cycle");
        assert!(
            matches!(&refused, Refused::Cyclic(ways) if ways.len() == 1
                && ways.iter().all(|way| way.contains("expat") && way.contains("xz"))),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused
                .to_string()
                .starts_with("the line's inputs cannot be built")
        );
    }
}
