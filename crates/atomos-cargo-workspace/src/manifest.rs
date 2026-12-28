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
//! fact of the program: it is read past here, and by the one reader of the
//! declaration, [`crate::origin`].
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
//! served from before its change. The one table for a target it reads past
//! is `[target.'cfg(loom)'.dev-dependencies]`, a crate's loom models'
//! (decision 0435): a development dependency, which no program links.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::PathBuf;

use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::Error;
use crate::document::{Read, entry, has_header, is_inline, strings, table_at};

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
    /// resolves features across ([`atomos_cargo::resolved`]), found as Cargo finds
    /// them by [`crate::members::found`]. The root manifest's alone has
    /// them.
    pub members: Vec<String>,
    /// `[workspace]`'s `exclude` as written: directories no pattern of
    /// `members` takes a member from.
    pub excluded: Vec<String>,
    /// `[workspace.package]`'s `version` as written: the version every
    /// member takes by `version.workspace = true`, and every release's
    /// (`docs/releases.md`). The root manifest's alone has it.
    pub version: Option<String>,
    /// The package's name, `[package]`'s `name`: none for the workspace's
    /// own manifest.
    pub name: Option<String>,
    /// The name of each `[[bin]]` target, in order: none where the package
    /// leaves its one program to Cargo's discovery of `src/main.rs`.
    pub binaries: Vec<String>,
    /// What `[package.metadata.atomos]` declares of the program the package
    /// builds, each fact by its key: every key of the section but its
    /// [`PLACE`], its [`FUZZING_ONLY`] and its [`TESTING_ONLY`].
    pub program: BTreeMap<String, Fact>,
    /// What the Debian package built from the package carries, as cargo-deb
    /// reads `[package.metadata.deb]`'s `assets`, in order: none where it
    /// declares no package, or declares them as no list.
    pub assets: Vec<Asset>,
}

/// One of the Debian package's assets: a file the build writes and where
/// the package installs it, each where the asset says it as a string --
/// a link cargo-deb lays (`{ dest, link_name }`) has no source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// The file, from the workspace's directory: `target/release/atomos`.
    pub source: Option<String>,
    /// Where it is installed, from `/`: a directory where it ends in `/`.
    pub destination: Option<String>,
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

/// The key of `[package.metadata.atomos]` that names the crate's features
/// only the tests may turn on, each a seam no program may hold -- the
/// replacement's `fault-injection` -- which `atomos_conformance`'s rule
/// C-CRYPTO-3 reads as it reads [`FUZZING_ONLY`]: a fence of the crate's,
/// and no fact of its program.
pub const TESTING_ONLY: &str = "testing-only";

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

/// The table of the facts a package declares of its program.
const FACTS: [&str; 3] = ["package", "metadata", "atomos"];

/// The tables of dependencies, by their headers: each of the one form, and
/// the one table for a target, the loom models' (decision 0435).
const DEPENDENCIES: [&[&str]; 5] = [
    &["dependencies"],
    &["dev-dependencies"],
    &["target", "cfg(loom)", "dev-dependencies"],
    &["build-dependencies"],
    &["workspace", "dependencies"],
];

/// The names Cargo reads a table of dependencies under, wherever it stands.
const DEPENDENCY_TABLES: [&str; 5] = [
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "dev_dependencies",
    "build_dependencies",
];

/// What a program's facts outside `[package.metadata.atomos]` are.
const FACTS_ELSEWHERE: &str = "a program's facts in another table than [package.metadata.atomos]";

/// What a `[patch]` or a `[replace]` is.
const REPLACED: &str = "a crate put in place of a registry's, which no rule allows";

/// What a name that is no string is.
const NAMELESS: &str = "a name that is no string";

/// The first refusal of a manifest's text, by its place.
struct Refusals<'t> {
    /// The text.
    text: &'t str,
    /// The refusal nearest its start: where, and for what form.
    first: Option<(usize, &'static str)>,
}

impl Refusals<'_> {
    /// The form `form` refused at `offset`, if it is the first yet.
    fn refuse(&mut self, offset: usize, form: &'static str) {
        if self.first.is_none_or(|(first, _)| offset < first) {
            self.first = Some((offset, form));
        }
    }
}

/// What a manifest says of the crates a build links.
///
/// # Errors
///
/// [`Error::Unparsed`] for a text TOML does not read; [`Error::Line`] for a
/// table of dependencies of a form other than `[dependencies]`,
/// `[dev-dependencies]`, `[target.'cfg(loom)'.dev-dependencies]`,
/// `[build-dependencies]` and `[workspace.dependencies]`, for a `[patch]`
/// or `[replace]` table, for an
/// entry of `[dependencies]` renamed with `package` or taken by its `path`,
/// for a `path` or `package` that is no string, for a package's or a
/// `[[bin]]`'s name that is no string, for `members` or `exclude` that are
/// no list of strings, for `[workspace.package]`'s `version` that is no
/// string, and for a program's fact outside
/// `[package.metadata.atomos]` -- in another table under it than the
/// crate's origin, `[package.metadata.atomos.origin]` and its
/// `[[package.metadata.atomos.origin.upstream]]`, which are read past --
/// under a dotted key, of another form than a string, `true`, `false`, an
/// array of strings or an inline table of strings under plain names each
/// written once, or declared twice -- the one nearest the text's start.
pub fn read(text: &str) -> Result<Manifest, Error> {
    let read = Read::of(text);
    if let Some(refused) = read.refused() {
        let said = refused.span.and_then(|span| text.get(span));
        let fact = facts(text, &read.root).is_some_and(|(facts, region)| {
            region.contains(&refused.offset)
                && facts.keys().any(|key| Some(key.get_ref().as_ref()) == said)
        });
        let within =
            facts(text, &read.root).is_some_and(|(_, region)| region.contains(&refused.offset));
        if refused.repeated && fact {
            return Err(Error::at(
                text,
                refused.offset,
                "a program's fact declared twice",
            ));
        }
        if refused.repeated && within {
            // A name said twice in a fact's inline table.
            return Err(Error::at(
                text,
                refused.offset,
                "a program's fact of another form",
            ));
        }
    }
    if let Some(error) = read.error(text) {
        return Err(error);
    }
    let mut refusals = Refusals { text, first: None };
    let mut manifest = Manifest::default();
    headers(&read.root, &[], &mut refusals);
    for (key, _) in &read.root {
        if matches!(key.get_ref().as_ref(), "patch" | "replace") {
            refusals.refuse(key.span().start, REPLACED);
        }
    }
    program(&read.root, &mut manifest, &mut refusals);
    package(&read.root, &mut manifest, &mut refusals);
    assets(&read.root, &mut manifest);
    workspace(&read.root, &mut manifest, &mut refusals);
    linked(&read.root, &mut manifest, &mut refusals);
    match refusals.first {
        Some((offset, form)) => Err(Error::at(text, offset, form)),
        None => Ok(manifest),
    }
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
/// [`Error::Unparsed`] for a text TOML does not read; [`Error::Line`] for a
/// `package` that is no string.
pub fn renamed(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let read = Read::of(text);
    if let Some(error) = read.error(text) {
        return Err(error);
    }
    let root = &read.root;
    let mut tables: Vec<&DeTable<'_>> = DEPENDENCY_TABLES
        .iter()
        .filter_map(|name| table_at(root, name))
        .collect();
    if let Some(workspace) = table_at(root, "workspace") {
        tables.extend(table_at(workspace, "dependencies"));
    }
    if let Some(targets) = table_at(root, "target") {
        for (_, target) in targets {
            if let DeValue::Table(target) = target.get_ref() {
                tables.extend(
                    DEPENDENCY_TABLES
                        .iter()
                        .filter_map(|name| table_at(target, name)),
                );
            }
        }
    }
    let mut renamed = BTreeMap::new();
    for (name, value) in tables.into_iter().flatten() {
        let DeValue::Table(fields) = value.get_ref() else {
            continue;
        };
        let Some((field, package)) = entry(fields, "package") else {
            continue;
        };
        let Some(package) = package.get_ref().as_str() else {
            return Err(Error::at(
                text,
                field.span().start,
                "a path or a package that is no string",
            ));
        };
        renamed.insert(name.get_ref().to_string(), package.to_owned());
    }
    Ok(renamed)
}

/// The setting `key` of `[package]` in `text`, a manifest, where it is a
/// string: what a reader of a crate as published or as its repository holds
/// it asks of the manifest -- its name, its repository -- with no judgement
/// of the rest of it. None where TOML refuses the text, or where the
/// setting is not there or is no string.
#[must_use]
pub fn package_text(text: &str, key: &str) -> Option<String> {
    let read = Read::of(text);
    if read.refused().is_some() {
        return None;
    }
    let (_, value) = table_at(&read.root, "package").and_then(|package| entry(package, key))?;
    value.get_ref().as_str().map(str::to_owned)
}

/// Every table of `table`, at `path`, declared by a header: refused where it
/// is a table of dependencies of another form than the five, a table of
/// patches or replacements, or one of a program's facts below theirs.
fn headers(table: &DeTable<'_>, path: &[&str], refusals: &mut Refusals<'_>) {
    for (key, value) in table {
        let names: Vec<&str> = path
            .iter()
            .copied()
            .chain([key.get_ref().as_ref()])
            .collect();
        if has_header(refusals.text, value) {
            let array = matches!(value.get_ref(), DeValue::Array(_));
            let form = match (array, names.as_slice()) {
                (
                    false,
                    ["package", "metadata", "atomos"] | ["package", "metadata", "atomos", "origin"],
                )
                | (true, ["package", "metadata", "atomos", "origin", "upstream"]) => None,
                (_, ["package", "metadata", "atomos", ..]) => Some(FACTS_ELSEWHERE),
                (_, ["patch" | "replace", ..]) => Some(REPLACED),
                (false, header) if DEPENDENCIES.contains(&header) => None,
                (_, header) if header.iter().any(|name| name.ends_with("dependencies")) => {
                    Some("a table of dependencies of another form")
                }
                _ => None,
            };
            if let Some(form) = form {
                refusals.refuse(value.span().start, form);
            }
        } else if matches!(value.get_ref(), DeValue::Table(_))
            && names
                .last()
                .is_some_and(|name| DEPENDENCY_TABLES.contains(name))
            && !DEPENDENCIES.contains(&names.as_slice())
        {
            // A table of dependencies a dotted key or an inline table
            // declares -- `[target.'cfg(unix)']` `dependencies.x = ...` --
            // is one of another form all the same.
            refusals.refuse(key.span().start, "a table of dependencies of another form");
        }
        match value.get_ref() {
            DeValue::Table(inner) => headers(inner, &names, refusals),
            DeValue::Array(items) => {
                for item in items {
                    if let DeValue::Table(inner) = item.get_ref() {
                        headers(inner, &names, refusals);
                    }
                }
            }
            _ => {}
        }
    }
}

/// `[package.metadata.atomos]`, where the manifest declares it by its
/// header, and the part of the text it is: from its header to the next
/// header, or to the end.
fn facts<'a, 't>(
    text: &str,
    root: &'a DeTable<'t>,
) -> Option<(&'a DeTable<'t>, std::ops::Range<usize>)> {
    let metadata = table_at(table_at(root, FACTS[0])?, FACTS[1])?;
    let (_, value) = entry(metadata, FACTS[2])?;
    let DeValue::Table(facts) = value.get_ref() else {
        return None;
    };
    if !has_header(text, value) {
        return None;
    }
    let start = value.span().start;
    let mut starts = Vec::new();
    header_starts(text, root, &mut starts);
    let end = starts
        .into_iter()
        .filter(|at| *at > start)
        .min()
        .unwrap_or(text.len());
    Some((facts, start..end))
}

/// Where each table of `table` declared by a header begins, into `starts`.
fn header_starts(text: &str, table: &DeTable<'_>, starts: &mut Vec<usize>) {
    for (_, value) in table {
        header_start(text, value, starts);
    }
}

/// Where `value` and each table within it declared by a header begin, into
/// `starts`: a table's and an array's items alike.
fn header_start(text: &str, value: &Spanned<DeValue<'_>>, starts: &mut Vec<usize>) {
    match value.get_ref() {
        DeValue::Table(inner) => {
            if has_header(text, value) {
                starts.push(value.span().start);
            }
            header_starts(text, inner, starts);
        }
        DeValue::Array(items) => {
            for item in items {
                header_start(text, item, starts);
            }
        }
        _ => {}
    }
}

/// What `[package.metadata.atomos]` declares of the program, into
/// `manifest`: each fact in one of its four forms, its [`PLACE`], its
/// [`FUZZING_ONLY`] and its [`TESTING_ONLY`] passed over. Its facts in any other
/// table -- by a dotted key reaching it, or an inline table holding it --
/// are refused, which would otherwise be read as absent, and their
/// defaults taken in their stead.
fn program(root: &DeTable<'_>, manifest: &mut Manifest, refusals: &mut Refusals<'_>) {
    let text = refusals.text;
    let Some(metadata) = table_at(root, FACTS[0]).and_then(|package| table_at(package, FACTS[1]))
    else {
        return;
    };
    let Some((key, atomos)) = entry(metadata, FACTS[2]) else {
        return;
    };
    let Some((facts, _)) = facts(text, root) else {
        // Tables of their own beneath it alone -- the crate's origin, or one
        // [`headers`] refuses by its own line -- and no fact beside them.
        let headed_alone = match atomos.get_ref() {
            DeValue::Table(within) => within.iter().all(|(_, value)| has_header(text, value)),
            _ => false,
        };
        if !headed_alone {
            refusals.refuse(key.span().start, FACTS_ELSEWHERE);
        }
        return;
    };
    for (key, value) in facts {
        let at = key.span().start;
        let name = key.get_ref().as_ref();
        if PLACE.contains(&name) || name == FUZZING_ONLY || name == TESTING_ONLY {
            continue;
        }
        let fact = match value.get_ref() {
            DeValue::String(said) => Fact::Text(said.to_string()),
            DeValue::Boolean(truth) => Fact::Truth(*truth),
            // A table of its own is refused as one below the facts', or
            // read past as the crate's origin.
            DeValue::Table(_) if has_header(text, value) => continue,
            DeValue::Table(pairs) if is_inline(text, value) => {
                let read: Option<BTreeMap<String, String>> = pairs
                    .iter()
                    .map(|(name, said)| {
                        let said = said.get_ref().as_str()?;
                        Some((name.get_ref().to_string(), said.to_owned()))
                    })
                    .collect();
                let Some(read) = read else {
                    refusals.refuse(at, "a program's fact of another form");
                    continue;
                };
                Fact::Pairs(read)
            }
            DeValue::Table(_) if !is_inline(text, value) => {
                refusals.refuse(at, "a program's fact under a dotted key");
                continue;
            }
            other => {
                let Some(texts) = strings(other) else {
                    refusals.refuse(at, "a program's fact of another form");
                    continue;
                };
                Fact::Texts(texts.into_iter().map(str::to_owned).collect())
            }
        };
        manifest.program.insert(key.get_ref().to_string(), fact);
    }
}

/// `[package.metadata.deb]`'s `assets`, into `manifest`: each a list of
/// its source, its destination and its mode, or a table of them, as
/// cargo-deb reads one, its source and destination where they are strings.
/// What cargo-deb reads otherwise -- a link, an asset of another form -- is
/// the Debian package's own to refuse, and read here as far as it says
/// either.
fn assets(root: &DeTable<'_>, manifest: &mut Manifest) {
    let Some((_, value)) = table_at(root, "package")
        .and_then(|package| table_at(package, "metadata"))
        .and_then(|metadata| table_at(metadata, "deb"))
        .and_then(|deb| entry(deb, "assets"))
    else {
        return;
    };
    let DeValue::Array(items) = value.get_ref() else {
        return;
    };
    for item in items {
        let said = |field: Option<&Spanned<DeValue<'_>>>| {
            field.and_then(|field| field.get_ref().as_str().map(str::to_owned))
        };
        let (source, destination) = match item.get_ref() {
            DeValue::Array(fields) => (said(fields.first()), said(fields.get(1))),
            DeValue::Table(fields) => (
                said(entry(fields, "source").map(|(_, value)| value)),
                said(entry(fields, "dest").map(|(_, value)| value)),
            ),
            _ => (None, None),
        };
        manifest.assets.push(Asset {
            source,
            destination,
        });
    }
}

/// The package's name and its `[[bin]]` targets' names, into `manifest`.
fn package(root: &DeTable<'_>, manifest: &mut Manifest, refusals: &mut Refusals<'_>) {
    if let Some((key, value)) = table_at(root, "package").and_then(|package| entry(package, "name"))
    {
        match value.get_ref().as_str() {
            Some(name) => manifest.name = Some(name.to_owned()),
            None => refusals.refuse(key.span().start, NAMELESS),
        }
    }
    let Some((_, binaries)) = entry(root, "bin") else {
        return;
    };
    let DeValue::Array(binaries) = binaries.get_ref() else {
        return;
    };
    for binary in binaries {
        let DeValue::Table(binary) = binary.get_ref() else {
            continue;
        };
        if let Some((key, value)) = entry(binary, "name") {
            match value.get_ref().as_str() {
                Some(name) => manifest.binaries.push(name.to_owned()),
                None => refusals.refuse(key.span().start, NAMELESS),
            }
        }
    }
}

/// The fields of a dependency's entry -- `name = { path = "x" }` and
/// `name.path = "x"` alike -- each by its key; none for a version alone,
/// `name = "1"`, and none for a table of its own header, which is refused
/// as a table of dependencies of another form.
fn fields<'a, 't>(
    text: &str,
    value: &'a Spanned<DeValue<'t>>,
) -> Vec<(&'a Spanned<Cow<'t, str>>, &'a Spanned<DeValue<'t>>)> {
    match value.get_ref() {
        DeValue::Table(fields) if !has_header(text, value) => fields.iter().collect(),
        _ => Vec::new(),
    }
}

/// The workspace's members and the paths and packages of its
/// dependencies, into `manifest`.
fn workspace(root: &DeTable<'_>, manifest: &mut Manifest, refusals: &mut Refusals<'_>) {
    let text = refusals.text;
    let Some(workspace) = table_at(root, "workspace") else {
        return;
    };
    if let Some((key, value)) = entry(workspace, "members") {
        let at = key.span().start;
        match strings(value.get_ref()) {
            None => refusals.refuse(at, "members that are no list of strings"),
            Some(members) => manifest.members = members.into_iter().map(str::to_owned).collect(),
        }
    }
    if let Some((key, value)) = entry(workspace, "exclude") {
        match strings(value.get_ref()) {
            None => refusals.refuse(key.span().start, "an exclude that is no list of strings"),
            Some(excluded) => {
                manifest.excluded = excluded.into_iter().map(str::to_owned).collect();
            }
        }
    }
    if let Some((key, value)) =
        table_at(workspace, "package").and_then(|package| entry(package, "version"))
    {
        match value.get_ref().as_str() {
            Some(version) => manifest.version = Some(version.to_owned()),
            None => refusals.refuse(key.span().start, "a version that is no string"),
        }
    }
    let Some(dependencies) = table_at(workspace, "dependencies") else {
        return;
    };
    for (name, value) in dependencies {
        for (field, value) in fields(text, value) {
            let place = match field.get_ref().as_ref() {
                "path" => true,
                "package" => false,
                _ => continue,
            };
            let Some(said) = value.get_ref().as_str() else {
                refusals.refuse(field.span().start, "a path or a package that is no string");
                continue;
            };
            let name = name.get_ref().to_string();
            if place {
                manifest.places.insert(name, PathBuf::from(said));
            } else {
                manifest.packages.insert(name, said.to_owned());
            }
        }
    }
}

/// Every crate `[dependencies]` names, into `manifest`: one renamed in the
/// crate's own manifest, or taken by its path there, refused.
fn linked(root: &DeTable<'_>, manifest: &mut Manifest, refusals: &mut Refusals<'_>) {
    let text = refusals.text;
    let Some(dependencies) = table_at(root, "dependencies") else {
        return;
    };
    for (name, value) in dependencies {
        let fields = fields(text, value);
        let named = |wanted: &str| {
            fields
                .iter()
                .find(|(field, _)| field.get_ref() == wanted)
                .map(|(field, _)| field.span().start)
        };
        if let Some(at) = named("package") {
            refusals.refuse(at, "a dependency renamed in a crate's own manifest");
        } else if let Some(at) = named("path") {
            refusals.refuse(
                at,
                "a dependency taken by its path rather than from the workspace",
            );
        }
        manifest.linked.push(name.get_ref().to_string());
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use proptest::prelude::{any, prop, prop_assert_eq, proptest};

    use super::{Asset, Error, Fact, Manifest, package_text, read, renamed};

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
             [target.'cfg(loom)'.dev-dependencies]\nloom = { workspace = true }\n\n\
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
    /// equivalence classes of the three forms a fact is written in, with
    /// the tables around them that say nothing of the program. Oracle: the
    /// manifest as Cargo's reference documents its fields.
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
        assert_eq!(workspace.version, None);
    }

    /// Requirement: the workspace's version is `[workspace.package]`'s
    /// `version`, which every member takes and every release is named by
    /// (`docs/releases.md`), and the landing rule until 1.0 ends by
    /// (decision 0438). Technique: equivalence classes -- the version in
    /// its table, a package's own version and a version under another
    /// table beside it, and none. Oracle: Cargo's reference, "The
    /// `[workspace.package]` table".
    #[test]
    fn the_workspace_s_version_is_its_package_table_s_and_no_other() {
        let manifest = read_whole(
            "[package]\nname = \"a\"\nversion = \"9.9.9\"\n\n\
             [workspace]\nmembers = []\n\n\
             [workspace.package]\nedition = \"2024\"\nversion = \"1.0.0\"\n\n\
             [workspace.metadata.other]\nversion = \"8\"\n",
        );
        assert_eq!(manifest.version.as_deref(), Some("1.0.0"));
        let dotted = read_whole("[workspace]\npackage.version = \"0.1.0\"\n");
        assert_eq!(dotted.version.as_deref(), Some("0.1.0"));
        assert_eq!(
            read_whole("[workspace.package]\nedition = \"2024\"\n").version,
            None
        );
    }

    /// Requirement: a library's fence of the features only the fuzz targets,
    /// or only the tests, may turn on (`fuzzing-only`, `testing-only`,
    /// C-CRYPTO-3) is no fact of a program, so that the crate that names it
    /// declares no program it does not build. Technique: equivalence
    /// classes -- the fence alone, and beside the crate's place and a
    /// program's fact. Oracle: the facts' definitions
    /// ([`super::FUZZING_ONLY`], [`super::TESTING_ONLY`]).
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
             [package.metadata.atomos]\nfuzzing-only = [\"harness\"]\nrole = \"app\"\n\
             testing-only = [\"fault-injection\"]\n",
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
            (
                "[package.metadata.atomos]\nrole = \"app\"\n[[bin]]\nname = \"a\"\n\
                 [package.metadata.atomos.x]\n",
                5,
                "a program's facts in another table than [package.metadata.atomos]",
            ),
        ] {
            assert_eq!(
                read(text),
                Err(Error::Line {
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
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form: "a program's facts in another table than [package.metadata.atomos]",
                }),
                "{text:?}"
            );
        }
    }

    /// Requirement: a program's facts are read beside every other form a
    /// manifest's tables take, and what names no program is no fact.
    /// Technique: partition -- the facts beside tables by header and
    /// inline, an array of inline tables and one of strings; a `[package.metadata]` without them; targets of
    /// other forms. Oracle: Cargo's manifest format -- a `[[bin]]` without
    /// a name is one Cargo names itself, and `bin` of another form names no
    /// program.
    #[test]
    fn the_facts_are_read_beside_every_form_of_table_and_nothing_else_is_one() {
        let text = "bin = [{ name = \"first\" }]\n[package]\nname = \"a\"\nkeywords = [\"x\"]\n\
                    [package.metadata.atomos]\nrole = \"app\"\n[dependencies]\nb = { workspace = true }\n";
        let said = read(text).map_err(|refused| atomos_error::said(&refused));
        assert_eq!(
            said.as_ref()
                .map(|read| (&read.binaries, &read.linked, read.program.len())),
            Ok((&vec!["first".to_owned()], &vec!["b".to_owned()], 1))
        );
        let other =
            read("[package.metadata]\nother = 1\n").map_err(|refused| atomos_error::said(&refused));
        assert_eq!(other.map(|read| read.program), Ok(BTreeMap::new()));
        for text in [
            "bin = \"a\"\n",
            "bin = [1]\n",
            "[[bin]]\npath = \"main.rs\"\n",
        ] {
            let said = read(text).map_err(|refused| atomos_error::said(&refused));
            assert_eq!(said.map(|read| read.binaries), Ok(Vec::new()), "{text}");
        }
        assert_eq!(
            read("[package.metadata]\natomos = 1\n"),
            Err(Error::Line {
                line: 2,
                text: "atomos = 1".to_owned(),
                form: "a program's facts in another table than [package.metadata.atomos]",
            })
        );
    }

    /// Requirement: a key said twice outside the program's facts is TOML's
    /// refusal, never named a fact declared twice. Technique: boundary --
    /// the key of a fact repeated in the table after the facts' own.
    /// Oracle: TOML's own refusal of a duplicate key, at its line.
    #[test]
    fn a_key_said_twice_after_the_facts_is_toml_s_refusal() {
        let text = "[package.metadata.atomos]\nrole = \"app\"\n[dependencies]\nrole = \"1\"\nrole = \"2\"\n";
        let refused = read(text).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unparsed { line: 5, .. }),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Each of `cases`, a manifest's text, read: refused at its line for
    /// its form.
    fn refused(cases: &[(&str, usize, &'static str)]) {
        for &(text, line, form) in cases {
            assert_eq!(
                read(text),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    /// Requirement: the one table for a target a manifest may have is the
    /// loom models' development dependencies (decision 0435); a target's
    /// other tables of dependencies are refused by their line.
    #[test]
    fn a_table_for_a_target_but_the_loom_models_is_refused() {
        refused(&[
            (
                "[package]\n[target.'cfg(unix)'.dev-dependencies]\n",
                2,
                "a table of dependencies of another form",
            ),
            (
                "[package]\n[target.'cfg(loom)'.dependencies]\n",
                2,
                "a table of dependencies of another form",
            ),
            (
                "[package]\n[target.'cfg(loom)'.build-dependencies]\n",
                2,
                "a table of dependencies of another form",
            ),
        ]);
    }

    #[test]
    fn a_form_that_could_hide_a_crate_linked_is_refused() {
        refused(&[
            (
                "[target.'cfg(unix)']\ndependencies.atomos-x = { workspace = true }\n",
                2,
                "a table of dependencies of another form",
            ),
            (
                "[target.'cfg(unix)']\ndependencies = { atomos-x = { workspace = true } }\n",
                2,
                "a table of dependencies of another form",
            ),
            (
                "target.'cfg(unix)'.build-dependencies.x = \"1\"\n",
                1,
                "a table of dependencies of another form",
            ),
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
        ]);
    }

    /// Requirement: the workspace's members and what it excludes are each a
    /// list of strings, and its version a string, or the manifest is
    /// refused by its line.
    #[test]
    fn a_workspace_s_members_or_exclude_of_another_form_is_refused() {
        for (text, line, form) in [
            (
                "[workspace]\nresolver = \"3\"\nmembers = \"crates/a\"\n",
                3,
                "members that are no list of strings",
            ),
            (
                "[workspace]\nmembers = [\"crates/*\"]\nexclude = \"fuzz\"\n",
                3,
                "an exclude that is no list of strings",
            ),
            (
                "[workspace.package]\nedition = \"2024\"\nversion = 1\n",
                3,
                "a version that is no string",
            ),
        ] {
            assert_eq!(
                read(text),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    /// Requirement: the Debian package's assets are read as cargo-deb reads
    /// them, a list or a table each, each source and destination where it
    /// is a string.
    #[test]
    fn the_debian_package_s_assets_are_read_as_cargo_deb_reads_them() {
        let asset = |source: Option<&str>, destination: Option<&str>| Asset {
            source: source.map(str::to_owned),
            destination: destination.map(str::to_owned),
        };
        let declared = read_whole(
            "[package]\nname = \"atomos-a\"\n\n[package.metadata.deb]\nassets = [\n  \
             [\"target/release/a\", \"usr/lib/atomos/\", \"755\"],\n  \
             { source = \"README.md\", dest = \"usr/share/doc/a/README\", mode = \"644\" },\n  \
             { dest = \"usr/bin/a\", link_name = \"../lib/atomos/a\" },\n  \
             \"target/release/b\",\n  [3],\n]\n",
        );
        assert_eq!(
            declared.assets,
            [
                asset(Some("target/release/a"), Some("usr/lib/atomos/")),
                asset(Some("README.md"), Some("usr/share/doc/a/README")),
                asset(None, Some("usr/bin/a")),
                asset(None, None),
                asset(None, None),
            ]
        );
        for text in [
            "[package]\nname = \"atomos-a\"\n",
            "[package.metadata.deb]\nassets = \"target/release/a\"\n",
        ] {
            assert_eq!(read_whole(text).assets, [], "{text:?}");
        }
    }

    /// Requirement: a fact's table of strings holds strings under plain
    /// names, each written once, or it is refused by its line.
    #[test]
    fn a_fact_s_table_of_another_form_is_refused() {
        for (text, line, form) in [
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
        ] {
            assert_eq!(
                read(text),
                Err(Error::Line {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned(),
                    form,
                }),
                "{text:?}"
            );
        }
    }

    /// Requirement: a manifest TOML does not read is refused, never read in
    /// part (decision 0159). Technique: fault injection, a text TOML does
    /// not read and a key or a table said twice outside the program's
    /// facts. Oracle: TOML's refusal, by the line it is on.
    /// Verifies: REQ-CI-24. Technique: equivalence partitioning over a
    /// setting of `[package]` written as a string, as another value, left
    /// out, and in a text TOML refuses. Oracle: specification (TOML and
    /// Cargo's manifest format): the string alone is the answer.
    #[test]
    fn a_package_s_setting_is_its_string_and_nothing_else() {
        let published = "[package]\nname = \"serde_json\"\n\
                         repository = \"https://github.com/serde-rs/json\"\n";
        assert_eq!(
            package_text(published, "name").as_deref(),
            Some("serde_json")
        );
        assert_eq!(
            package_text(published, "repository").as_deref(),
            Some("https://github.com/serde-rs/json")
        );
        assert_eq!(package_text(published, "homepage"), None);
        assert_eq!(
            package_text("[package]\nname.workspace = true\n", "name"),
            None
        );
        assert_eq!(package_text("[workspace]\nmembers = []\n", "name"), None);
        assert_eq!(
            package_text("[package]\nname = \"a\"\nname = \"b\"\n", "name"),
            None
        );
    }

    #[test]
    fn a_text_toml_does_not_read_is_refused_by_its_line() {
        for (text, line) in [
            ("[dependencies]\na = \"open\n", 2),
            ("[dependencies]\na = \"1\"\na = \"2\"\n", 3),
            ("[package]\nname = \"a\"\n[package]\n", 3),
        ] {
            let refused = read(text);
            assert!(
                matches!(
                    &refused,
                    Err(Error::Unparsed { line: at, text: said, source })
                        if *at == line
                            && said == text.lines().nth(line - 1).unwrap_or_default()
                            && !source.message().is_empty()
                ),
                "{text:?}: {refused:?}"
            );
        }
        // TOML's own error is the refusal's cause, never only its text: a
        // caller walks to it, and `said` says it beneath the line.
        let refused = read("[dependencies]\na = \"open\n").expect_err("refused");
        assert_eq!(refused.to_string(), "line 2, \"a = \\\"open\", is no TOML");
        let cause = std::error::Error::source(&refused)
            .and_then(|cause| cause.downcast_ref::<Box<toml::de::Error>>())
            .unwrap_or_else(|| panic!("no TOML error beneath {refused:?}"));
        assert_eq!(
            cause
                .span()
                .map(|span| span.start >= "[dependencies]\n".len()),
            Some(true),
            "{cause:?}"
        );
        assert!(
            atomos_error::said(&refused).contains(cause.message()),
            "{}",
            atomos_error::said(&refused)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn what_a_manifest_links_is_every_crate_its_dependencies_name(
            names in prop::collection::vec("[a-z][a-z0-9_-]{0,8}", 0..12),
            noise in any::<String>(),
        ) {
            // A key said twice is no TOML: each name once, in its order.
            let mut names = names;
            let mut seen = std::collections::BTreeSet::new();
            names.retain(|name| seen.insert(name.clone()));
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
