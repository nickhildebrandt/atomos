// SPDX-License-Identifier: Apache-2.0

//! What a manifest says of the crates a build links, and where the
//! workspace's manifest says each crate it builds from a path is: what a
//! build script needs to know which sources can change what it compiles,
//! without running Cargo (§3). And what it says of the programs it
//! builds: its package's name, its `[[bin]]` targets, the workspace's
//! members, and the facts `[package.metadata.atomos]` declares of the
//! program, which the one table of atomos's programs is derived from
//! (`atomos-programs`). The crate's origin, declared beside them in
//! `[package.metadata.atomos.origin]` and its
//! `[[package.metadata.atomos.origin.upstream]]` (decision 0149), is no
//! fact of the program: it is read past here, and by the repository's rule
//! of origins alone (`atomos-conformance`, C-ORIGIN-1).
//!
//! Nothing is decided by a crate's name. A crate is the workspace's when the
//! workspace's manifest gives it a `path` in `[workspace.dependencies]`; any
//! other crate comes from a registry, pinned by the lock (decision 0159).
//! There is no third kind: another's code is a dependency as published or
//! adopted under `crates/` (decision 0149), so a `[patch]` or `[replace]`
//! table is refused.
//!
//! It reads the one shape every manifest of the workspace has (§5d rule 2)
//! and refuses what it does not know rather than passing over it: a table
//! of dependencies of another form -- one for a target, one per crate --
//! a dependency renamed in a crate's own manifest, or one taken by its path
//! there rather than from the workspace, read past, would leave a crate it
//! links out of an epoch, and every result that depends on it would be
//! served from before its change.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::Error;
use crate::toml::{Statement, Token, inline, statements, string, strings};

/// What a manifest says of the crates a build links.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manifest {
    /// Every crate its `[dependencies]` names, by the name it is linked
    /// under: what a build of it links, in order.
    pub linked: Vec<String>,
    /// Where each crate of `[workspace.dependencies]` that has a `path` is:
    /// the crates of the workspace. The root manifest's alone has them.
    pub places: BTreeMap<String, PathBuf>,
    /// The package each entry of `[workspace.dependencies]` renamed with
    /// `package` is, by the name it is linked under.
    pub packages: BTreeMap<String, String>,
    /// `[workspace]`'s `members` as written, each a directory or a pattern
    /// of them: the crates the workspace builds, whose manifests cargo
    /// resolves features across ([`crate::resolved`]), found as Cargo finds
    /// them by [`crate::members::found`]. The root manifest's alone has
    /// them.
    pub members: Vec<String>,
    /// `[workspace]`'s `exclude` as written: directories no pattern of
    /// `members` takes a member from.
    pub excluded: Vec<String>,
    /// The package's name, `[package]`'s `name`: none for the workspace's
    /// own manifest.
    pub name: Option<String>,
    /// The name of each `[[bin]]` target, in order: none where the package
    /// leaves its one program to Cargo's discovery of `src/main.rs`.
    pub binaries: Vec<String>,
    /// What `[package.metadata.atomos]` declares of the program the package
    /// builds, each fact by its key: every key of the section but its
    /// [`PLACE`] and its [`FUZZING_ONLY`].
    pub program: BTreeMap<String, Fact>,
}

/// The keys of `[package.metadata.atomos]` that say where the crate belongs
/// -- its place in the domain table and its name after the repository's
/// move, which `atomos_conformance::domains` reads (C-CRATES-3) -- and no
/// fact of its program.
pub const PLACE: [&str; 2] = ["domain", "renamed"];

/// The key of `[package.metadata.atomos]` that names the crate's features
/// only the fuzz targets may turn on, each opening a keyed layer for them,
/// which `atomos_conformance`'s rule C-CRYPTO-3 reads -- a fence of the
/// crate's, and no fact of its program.
pub const FUZZING_ONLY: &str = "fuzzing-only";

/// A fact `[package.metadata.atomos]` declares: one string, `true` or
/// `false`, an array of strings, or an inline table of strings -- the four
/// forms its facts are written in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// `key = "text"`.
    Text(String),
    /// `key = true`, `key = false`.
    Truth(bool),
    /// `key = ["a", "b"]`.
    Texts(Vec<String>),
    /// `key = { a = "x", b = "y" }`, each name once and plain, by its
    /// name.
    Pairs(BTreeMap<String, String>),
}

impl Manifest {
    /// The package a name a crate links under is: the one it was renamed
    /// to in `[workspace.dependencies]`, or the name itself.
    #[must_use]
    pub fn package<'a>(&'a self, linked: &'a str) -> &'a str {
        self.packages.get(linked).map_or(linked, String::as_str)
    }
}

/// The tables a manifest is read in, by their headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    /// Before any header: where a dotted `patch.<registry>` key would put a
    /// table of patches all the same.
    Root,
    Linked,
    /// `[workspace]`, where `members` is.
    Members,
    Workspace,
    /// `[package]`.
    Package,
    /// `[[bin]]`.
    Binary,
    /// `[package.metadata.atomos]`.
    Program,
    /// `[package.metadata.atomos.origin]` and its
    /// `[[package.metadata.atomos.origin.upstream]]`: the crate's origin,
    /// no fact of its program.
    Origin,
    Other,
}

/// What a manifest says of the crates a build links.
///
/// # Errors
///
/// [`Error`] for a line the reading of TOML cannot place, for a table of
/// dependencies of a form other than `[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]` and
/// `[workspace.dependencies]`, for a `[patch]` or `[replace]` table, for an
/// entry of `[dependencies]` renamed with `package` or taken by its `path`,
/// for a `path` or `package` that is no string, for a package's or a
/// `[[bin]]`'s name that is no string, for `members` or `exclude` that are
/// no list of strings, and for a program's fact outside
/// `[package.metadata.atomos]` -- in another table under it than the
/// crate's origin, `[package.metadata.atomos.origin]` and its
/// `[[package.metadata.atomos.origin.upstream]]`, which are read past --
/// under a dotted key, of another form than a string, `true`, `false`, an
/// array of strings or an inline table of strings under plain names each
/// written once, or declared twice.
pub fn read(text: &str) -> Result<Manifest, Error> {
    let mut manifest = Manifest::default();
    let mut table = Table::Root;
    let mut at: Vec<String> = Vec::new();
    for statement in statements(text)? {
        let refused = |line: usize, form| refusal(text, line, form);
        match statement {
            Statement::Header { names, array, line } => {
                at.clone_from(&names);
                table = table_of(&names, array, (text, line))?;
            }
            Statement::Pair { key, value, line } => {
                if !matches!(table, Table::Program | Table::Origin)
                    && reaches_the_facts(&at, &key, &value)
                {
                    return Err(refused(
                        line,
                        "a program's facts in another table than [package.metadata.atomos]",
                    ));
                }
                let name = &key[0];
                let fields = fields(&key[1..], &value);
                match table {
                    Table::Linked => {
                        if fields.iter().any(|(field, _)| *field == "package") {
                            return Err(refused(
                                line,
                                "a dependency renamed in a crate's own manifest",
                            ));
                        }
                        if fields.iter().any(|(field, _)| *field == "path") {
                            return Err(refused(
                                line,
                                "a dependency taken by its path rather than from the workspace",
                            ));
                        }
                        manifest.linked.push(name.clone());
                    }
                    Table::Workspace => {
                        for (field, value) in fields {
                            let into = match field {
                                "package" => None,
                                "path" => Some(&mut manifest.places),
                                _ => continue,
                            };
                            let Some(said) = string(value) else {
                                return Err(refused(line, "a path or a package that is no string"));
                            };
                            match into {
                                Some(places) => {
                                    places.insert(name.clone(), PathBuf::from(said));
                                }
                                None => {
                                    manifest.packages.insert(name.clone(), said.to_owned());
                                }
                            }
                        }
                    }
                    Table::Root if matches!(name.as_str(), "patch" | "replace") => {
                        return Err(refused(
                            line,
                            "a crate put in place of a registry's, which no rule allows",
                        ));
                    }
                    Table::Package | Table::Binary | Table::Members | Table::Program => {
                        described(&mut manifest, table, (&key, &value), (text, line))?;
                    }
                    Table::Root | Table::Origin | Table::Other => {}
                }
            }
        }
    }
    Ok(manifest)
}

/// Every dependency `text`, a manifest, renames with `package`, by the key
/// it is declared under -- the name its Rust calls the crate by -- with the
/// package it is: in each of its tables of dependencies,
/// `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`,
/// `[workspace.dependencies]` and a target's, an entry written inline,
/// dotted or under a header of its own (`[dependencies.name]`). Unlike
/// [`read`], it reads every manifest of the repository, the fuzz targets'
/// among them, which take their crates by path: a rule that judges what a
/// crate is called reads them all, and passes over every other form.
///
/// # Errors
///
/// [`Error`] for a line the reading of TOML cannot place, and for a
/// `package` that is no string.
pub fn renamed(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let is_dependencies = |name: &String| name.ends_with("dependencies");
    let mut renamed = BTreeMap::new();
    let mut at: Vec<String> = Vec::new();
    for statement in statements(text)? {
        match statement {
            Statement::Header { names, .. } => at = names,
            Statement::Pair { key, value, line } => {
                // The entry and its fields: `[dependencies]` `name = {..}`
                // or `name.package = ..`, or `[dependencies.name]`
                // `package = ..`.
                let (name, fields) = match at.as_slice() {
                    [.., table] if is_dependencies(table) => {
                        (key[0].as_str(), fields(&key[1..], &value))
                    }
                    [.., table, name] if is_dependencies(table) => {
                        (name.as_str(), fields(&key, &value))
                    }
                    _ => continue,
                };
                for (field, value) in fields {
                    if field != "package" {
                        continue;
                    }
                    let Some(package) = string(value) else {
                        return Err(refusal(text, line, "a path or a package that is no string"));
                    };
                    renamed.insert(name.to_owned(), package.to_owned());
                }
            }
        }
    }
    Ok(renamed)
}

/// The table a header opens -- `[names]`, or `[[names]]` where `array` --
/// or its line `line` of `text` refused for its form.
fn table_of(names: &[String], array: bool, (text, line): (&str, usize)) -> Result<Table, Error> {
    let refused = |form| Err(refusal(text, line, form));
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    Ok(match (array, names.as_slice()) {
        (false, ["dependencies"]) => Table::Linked,
        (false, ["workspace"]) => Table::Members,
        (false, ["workspace", "dependencies"]) => Table::Workspace,
        (false, ["dev-dependencies" | "build-dependencies"]) => Table::Other,
        (false, ["package"]) => Table::Package,
        (true, ["bin"]) => Table::Binary,
        (false, ["package", "metadata", "atomos"]) => Table::Program,
        (false, ["package", "metadata", "atomos", "origin"])
        | (true, ["package", "metadata", "atomos", "origin", "upstream"]) => Table::Origin,
        (_, ["package", "metadata", "atomos", ..]) => {
            return refused("a program's facts in another table than [package.metadata.atomos]");
        }
        (_, ["patch" | "replace", ..]) => {
            return refused("a crate put in place of a registry's, which no rule allows");
        }
        (_, names) if names.iter().any(|name| name.ends_with("dependencies")) => {
            return refused("a table of dependencies of another form");
        }
        _ => Table::Other,
    })
}

/// The refusal of line `line` of `text` for the form `form`.
fn refusal(text: &str, line: usize, form: &'static str) -> Error {
    Error {
        line,
        text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
        form,
    }
}

/// What `key = value` of `table` -- `[package]`, a `[[bin]]`,
/// `[workspace]` or `[package.metadata.atomos]` -- says of the program a
/// package builds, put into `manifest`; or its line `line` of `text`
/// refused for its form.
fn described(
    manifest: &mut Manifest,
    table: Table,
    (key, value): (&[String], &[Token]),
    (text, line): (&str, usize),
) -> Result<(), Error> {
    let refused = |form| refusal(text, line, form);
    let one = |field: &str| matches!(key, [only] if only == field);
    match table {
        Table::Package if one("name") => {
            manifest.name = Some(
                string(value)
                    .ok_or_else(|| refused("a name that is no string"))?
                    .to_owned(),
            );
        }
        Table::Binary if one("name") => {
            let name = string(value).ok_or_else(|| refused("a name that is no string"))?;
            manifest.binaries.push(name.to_owned());
        }
        Table::Members if one("members") => {
            let members =
                strings(value).ok_or_else(|| refused("members that are no list of strings"))?;
            manifest.members = members.into_iter().map(str::to_owned).collect();
        }
        Table::Members if one("exclude") => {
            let excluded =
                strings(value).ok_or_else(|| refused("an exclude that is no list of strings"))?;
            manifest.excluded = excluded.into_iter().map(str::to_owned).collect();
        }
        Table::Program => {
            let [fact] = key else {
                return Err(refused("a program's fact under a dotted key"));
            };
            if PLACE.contains(&fact.as_str()) || fact == FUZZING_ONLY {
                return Ok(());
            }
            let read = fact_of(value).ok_or_else(|| refused("a program's fact of another form"))?;
            if manifest.program.insert(fact.clone(), read).is_some() {
                return Err(refused("a program's fact declared twice"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Whether `key = value`, under the header `at`, writes into
/// `[package.metadata.atomos]` from outside it: by a dotted key reaching it
/// (`[package]` `metadata.atomos.role = ...`) or by an inline table holding
/// it (`[package.metadata]` `atomos = { ... }`). Such a fact would be read as
/// absent, and its default taken in its stead.
fn reaches_the_facts(at: &[String], key: &[String], value: &[Token]) -> bool {
    const FACTS: [&str; 3] = ["package", "metadata", "atomos"];
    let path: Vec<&str> = at.iter().chain(key).map(String::as_str).collect();
    let shared = path
        .iter()
        .zip(FACTS)
        .take_while(|(written, fact)| **written == *fact)
        .count();
    shared == FACTS.len()
        || (shared == path.len()
            && value
                .iter()
                .any(|token| matches!(token, Token::Word(word) if word == FACTS[2])))
}

/// A fact of `[package.metadata.atomos]`, where `value` is one of its four
/// forms.
fn fact_of(value: &[Token]) -> Option<Fact> {
    if let Some(text) = string(value) {
        return Some(Fact::Text(text.to_owned()));
    }
    if let Some(texts) = strings(value) {
        return Some(Fact::Texts(texts.into_iter().map(str::to_owned).collect()));
    }
    if let Some(pairs) = inline(value) {
        let mut read = BTreeMap::new();
        for (names, value) in pairs {
            let ([name], Some(text)) = (names.as_slice(), string(value)) else {
                return None;
            };
            if read.insert((*name).to_owned(), text.to_owned()).is_some() {
                return None;
            }
        }
        return Some(Fact::Pairs(read));
    }
    match value {
        [Token::Word(word)] if word == "true" => Some(Fact::Truth(true)),
        [Token::Word(word)] if word == "false" => Some(Fact::Truth(false)),
        _ => None,
    }
}

/// The fields of a dependency's entry -- `name = { path = "x" }` and
/// `name.path = "x"` alike -- each by its first name; none for a version
/// alone, `name = "1"`.
fn fields<'a>(rest: &'a [String], value: &'a [Token]) -> Vec<(&'a str, &'a [Token])> {
    match rest.first() {
        Some(field) => vec![(field.as_str(), value)],
        None => inline(value)
            .unwrap_or_default()
            .into_iter()
            .map(|(key, value)| (key[0], value))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use proptest::prelude::{any, prop, prop_assert_eq, proptest};

    use super::{Error, Fact, Manifest, read, renamed};

    fn read_whole(text: &str) -> Manifest {
        read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: REQ-CI-24. Technique: equivalence partitioning over the
    /// tables a dependency is declared in and the three ways an entry is
    /// written. Oracle: specification (Cargo's manifest format): every entry
    /// renamed with `package` is found by its key, a path taken beside it
    /// refuses nothing, and a `package` that is no string is refused.
    #[test]
    fn every_dependency_renamed_is_found_in_every_table_and_form_a_path_beside_it() {
        let found = renamed(
            "[package]\nname = \"atomos-fuzz\"\n\n\
             [dependencies]\n\
             atomos-a = { path = \"../crates/atomos-a\" }\n\
             inline = { package = \"one\", version = \"1\" }\n\
             dotted.package = \"two\"\n\
             plain = \"1\"\n\n\
             [dev-dependencies]\ndev = { package = \"three\", path = \"../x\" }\n\n\
             [build-dependencies]\nbuilt = { package = \"four\" }\n\n\
             [target.'cfg(unix)'.dependencies]\nunix = { package = \"five\" }\n\n\
             [dependencies.headed]\nversion = \"1\"\npackage = \"six\"\n\n\
             [workspace.dependencies]\nshared = { package = \"seven\" }\n\n\
             [package.metadata]\nnot = { package = \"a dependency\" }\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            found,
            [
                ("inline", "one"),
                ("dotted", "two"),
                ("dev", "three"),
                ("built", "four"),
                ("unix", "five"),
                ("headed", "six"),
                ("shared", "seven"),
            ]
            .map(|(key, package)| (key.to_owned(), package.to_owned()))
            .into_iter()
            .collect::<BTreeMap<_, _>>()
        );
        assert!(renamed("[dependencies]\nnamed = { package = 1 }\n").is_err());
        assert!(renamed("[dependencies\n").is_err());
    }

    #[test]
    fn a_crate_links_every_crate_its_dependencies_name_whatever_it_is_called() {
        let manifest = read_whole(
            "[package]\nname = \"atomos-modules\" # the crate\n\
             description = \"\"\"\n[dependencies]\nnot = { a = \"table\" }\"\"\"\n\n\
             [dependencies]\n\
             # a comment, and a crate of another's\n\
             atomos-config = { workspace = true }\n\
             hex = { workspace = true }\n\
             atomos-journal.workspace = true\n\
             liblzma = \"0.4\"\n\
             atomos-node = { workspace = true, features = [\"package-units\",\n    \"more\"] }\n\n\
             [dev-dependencies]\natomos-engine = { workspace = true }\n\
             other = { path = \"../other\", package = \"renamed\" }\n\n\
             [build-dependencies] # the script's\natomos-epoch = { workspace = true }\n\n\
             [lints]\nworkspace = true\n",
        );
        assert_eq!(
            manifest,
            Manifest {
                linked: [
                    "atomos-config",
                    "hex",
                    "atomos-journal",
                    "liblzma",
                    "atomos-node"
                ]
                .map(str::to_owned)
                .to_vec(),
                name: Some("atomos-modules".to_owned()),
                ..Manifest::default()
            }
        );
    }

    #[test]
    fn the_workspace_s_crates_are_those_it_gives_a_path_not_a_name() {
        let manifest = read_whole(
            "[workspace]\nmembers = [\"crates/atomos-a\"]\n\n\
             [workspace.dependencies]\n\
             atomos-a = { path = \"crates/atomos-a\", version = \"0.1.0\" }\n\
             b = { version = \"0.1.0\", path = \"crates/b\" }\n\
             atomos-c = { version = \"0.1.0\" }\n\
             adw = { package = \"libadwaita\", version = \"0.9\" }\n\
             d.path = \"crates/d\"\n\
             thiserror = \"2\"\n",
        );
        assert_eq!(
            manifest.places,
            BTreeMap::from([
                ("atomos-a".to_owned(), PathBuf::from("crates/atomos-a")),
                ("b".to_owned(), PathBuf::from("crates/b")),
                ("d".to_owned(), PathBuf::from("crates/d")),
            ])
        );
        assert_eq!(
            manifest.packages,
            BTreeMap::from([("adw".to_owned(), "libadwaita".to_owned())])
        );
        assert_eq!(manifest.members, ["crates/atomos-a"]);
        assert_eq!(manifest.package("adw"), "libadwaita");
        assert_eq!(manifest.package("b"), "b");
        assert_eq!(manifest.linked, Vec::<String>::new());
    }

    /// Requirement: the one table of programs is derived from what each
    /// package's manifest declares (`atomos-programs`). Technique:
    /// equivalence classes of the four forms a fact is written in, with
    /// the tables around them and the keys of the crate's place beside them
    /// that say nothing of the program. Oracle: the
    /// manifest as Cargo's reference documents its fields.
    #[test]
    fn a_program_s_name_targets_and_facts_are_read_as_its_manifest_declares_them() {
        let manifest = read_whole(
            "[package]\nname = \"atomos-clocks\"\nversion.workspace = true\n\
             metadata.cargo-machete.ignored = [\"a\"]\n\n\
             [package.metadata.deb]\nassets = [[\"a\", \"b\", \"644\"]]\n\n\
             [package.metadata.atomos]\ndomain = \"desktop/apps/clocks\"\nrole = \"app\"\n\
             renamed = \"atomos-clocks-app\"\nsession = false\n\
             needs = [\"atomos-wake\", \"atomos-clocks-alarms\"]\nentry = true\n\
             waits = { atomos-power = \"M12.50\", \"atomos-scand\" = \"M22.130\" }\n\n\
             [[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n\n[[bin]]\nname = \"two\"\n\n\
             [lints]\nworkspace = true\n",
        );
        assert_eq!(manifest.name.as_deref(), Some("atomos-clocks"));
        assert_eq!(manifest.binaries, ["one", "two"]);
        assert_eq!(
            manifest.program,
            BTreeMap::from([
                ("role".to_owned(), Fact::Text("app".to_owned())),
                ("session".to_owned(), Fact::Truth(false)),
                (
                    "needs".to_owned(),
                    Fact::Texts(vec![
                        "atomos-wake".to_owned(),
                        "atomos-clocks-alarms".to_owned()
                    ])
                ),
                ("entry".to_owned(), Fact::Truth(true)),
                (
                    "waits".to_owned(),
                    Fact::Pairs(BTreeMap::from([
                        ("atomos-power".to_owned(), "M12.50".to_owned()),
                        ("atomos-scand".to_owned(), "M22.130".to_owned()),
                    ]))
                ),
            ])
        );
        let workspace = read_whole(
            "[workspace]\nresolver = \"3\"\nmembers = [\n    \"crates/a\",\n    \"crates/*/atomos-*\",\n]\nexclude = [\"fuzz\"]\n",
        );
        assert_eq!(workspace.members, ["crates/a", "crates/*/atomos-*"]);
        assert_eq!(workspace.excluded, ["fuzz"]);
        assert_eq!(workspace.name, None);
    }

    /// Requirement: a library's fence of the features only the fuzz targets
    /// may turn on (`fuzzing-only`, C-CRYPTO-3) is no fact of a program, so
    /// that the crate that names it declares no program it does not build.
    /// Technique: equivalence classes -- the fence alone, and beside the
    /// crate's place and a program's fact. Oracle: the fact's definition
    /// ([`super::FUZZING_ONLY`]).
    #[test]
    fn a_fence_of_features_for_the_fuzz_targets_is_no_fact_of_a_program() {
        let library = read_whole(
            "[package]\nname = \"atomos-cryptography\"\n\n\
             [package.metadata.atomos]\ndomain = \"foundation\"\nfuzzing-only = [\"harness\"]\n\n\
             [features]\nharness = []\n",
        );
        assert_eq!(library.name.as_deref(), Some("atomos-cryptography"));
        assert_eq!(library.program, BTreeMap::new());
        let program = read_whole(
            "[package]\nname = \"atomos-clocks\"\n\n\
             [package.metadata.atomos]\nfuzzing-only = [\"harness\"]\nrole = \"app\"\n",
        );
        assert_eq!(
            program.program,
            BTreeMap::from([("role".to_owned(), Fact::Text("app".to_owned()))])
        );
    }

    /// Requirement: a fact the derivation cannot read is refused, never
    /// passed over -- a program read without it would be placed or carried
    /// otherwise than its crate declares. Technique: one breaker per
    /// refusal. Oracle: the reader's own contract, as its documentation
    /// states it.
    #[test]
    fn a_program_s_fact_the_reading_cannot_take_is_refused() {
        for (text, line, form) in [
            (
                "[package.metadata.atomos]\nrole = 3\n",
                2,
                "a program's fact of another form",
            ),
            (
                "[package.metadata.atomos]\nwaits = { atomos-power = 3 }\n",
                2,
                "a program's fact of another form",
            ),
            (
                "[package.metadata.atomos]\nwaits = { atomos.power = \"M12.50\" }\n",
                2,
                "a program's fact of another form",
            ),
            (
                "[package.metadata.atomos]\nwaits = { a = \"M1.1\", a = \"M1.2\" }\n",
                2,
                "a program's fact of another form",
            ),
            (
                "[package.metadata.atomos]\nrole = \"app\"\nrole = \"helper\"\n",
                3,
                "a program's fact declared twice",
            ),
            (
                "[package.metadata.atomos]\ndata.entry = true\n",
                2,
                "a program's fact under a dotted key",
            ),
            (
                "[package.metadata.atomos.data]\n",
                1,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            (
                "[package]\nmetadata.atomos.role = \"app\"\n",
                2,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            (
                "[package.metadata]\natomos.role = \"app\"\n",
                2,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            (
                "[package.metadata]\natomos = { role = \"app\" }\n",
                2,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            (
                "[package]\nmetadata = { atomos = { carried = false } }\n",
                2,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            (
                "package.metadata.atomos.role = \"app\"\n",
                1,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
            ("[package]\nname = 1\n", 2, "a name that is no string"),
            ("[[bin]]\nname = [\"a\"]\n", 2, "a name that is no string"),
        ] {
            assert_eq!(
                read(text),
                Err(Error {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    /// Requirement: the crate's origin, declared under
    /// `[package.metadata.atomos]` in its own two tables, is read past and
    /// changes no fact of the program; any other table under it is still
    /// refused. Technique: partition -- the facts with and without the
    /// origin's tables, and the tables beside them the origin's are not.
    /// Oracle: the facts as written, and the reader's own refusals.
    #[test]
    fn the_crate_s_origin_is_read_past_and_no_fact_of_its_program() {
        let facts = "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n";
        let origin = "\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
                      [[package.metadata.atomos.origin.upstream]]\nname = \"a\"\n\
                      source = \"crates.io\"\nversion = \"1.0.0\"\n\n\
                      [[package.metadata.atomos.origin.upstream]]\nname = \"b\"\n\
                      version = \"2.0.0\"\n\n[dependencies]\nlinked = { workspace = true }\n";
        let alone = read_whole(&format!(
            "{facts}\n[dependencies]\nlinked = {{ workspace = true }}\n"
        ));
        let declared = read_whole(&format!("{facts}{origin}"));
        assert_eq!(declared, alone);
        assert_eq!(
            declared.program,
            BTreeMap::from([("role".to_owned(), Fact::Text("app".to_owned()))])
        );
        assert_eq!(declared.linked, ["linked"]);
        for (text, line) in [
            ("[[package.metadata.atomos.origin]]\n", 1),
            ("[package.metadata.atomos.origin.upstream]\n", 1),
            ("[package.metadata.atomos.origin.other]\n", 1),
            (
                "[package.metadata.atomos.origin]\nkind = \"own\"\n[package.metadata.atomos.data]\n",
                3,
            ),
        ] {
            assert_eq!(
                read(text),
                Err(Error {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form: "a program's facts in another table than [package.metadata.atomos]",
                }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_form_that_could_hide_a_crate_linked_is_refused() {
        for (text, line, form) in [
            (
                "[package]\n[target.'cfg(unix)'.dependencies]\n",
                2,
                "a table of dependencies of another form",
            ),
            (
                "[dependencies.atomos-a]\nworkspace = true\n",
                1,
                "a table of dependencies of another form",
            ),
            (
                "[[dependencies]]\n",
                1,
                "a table of dependencies of another form",
            ),
            (
                "[package]\n\n[patch.crates-io]\na = { path = \"forks/a\" }\n",
                3,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "[patch]\n",
                1,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "[[patch.crates-io]]\n",
                1,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "[replace]\n\"a:1.0.0\" = { path = \"a\" }\n",
                1,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "name = \"top\"\npatch.crates-io.a.path = \"forks/a\"\n",
                2,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "replace = { \"a:1.0.0\" = { path = \"a\" } }\n",
                1,
                "a crate put in place of a registry's, which no rule allows",
            ),
            (
                "[dependencies]\nours = { package = \"a\", workspace = true }\n",
                2,
                "a dependency renamed in a crate's own manifest",
            ),
            (
                "[dependencies]\nours.package = \"a\"\n",
                2,
                "a dependency renamed in a crate's own manifest",
            ),
            (
                "[dependencies]\n\nnear = { path = \"../near\" }\n",
                3,
                "a dependency taken by its path rather than from the workspace",
            ),
            (
                "[workspace.dependencies]\na = { path = 1 }\n",
                2,
                "a path or a package that is no string",
            ),
            (
                "[workspace.dependencies]\na.package = [\"b\"]\n",
                2,
                "a path or a package that is no string",
            ),
            (
                "[workspace]\nresolver = \"3\"\nmembers = \"crates/a\"\n",
                3,
                "members that are no list of strings",
            ),
            (
                "[workspace]\nmembers = []\nexclude = \"fuzz\"\n",
                3,
                "an exclude that is no list of strings",
            ),
            ("[dependencies]\na = \"open\n", 2, "a string never closed"),
        ] {
            assert_eq!(
                read(text),
                Err(Error {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_a_manifest_links_is_every_crate_its_dependencies_name(
            names in prop::collection::vec("[a-z][a-z0-9_-]{0,8}", 0..12),
            noise in any::<String>(),
        ) {
            let mut text = String::from("[dependencies]\n");
            for name in &names {
                text.push_str(name);
                text.push_str(" = { workspace = true }\n");
            }
            text.push_str("\n[dev-dependencies]\nelsewhere = { workspace = true }\n");
            prop_assert_eq!(read_whole(&text).linked, names);
            // Any text is read or refused, never more.
            let _ = read(&noise);
        }
    }
}
