// SPDX-License-Identifier: Apache-2.0

//! A crate's source as the modules an epoch is made of, and what each
//! reaches: the modules of the crate, closed over on the one dependency
//! model's engine (decision 0159), and the crates it links that their code
//! names.
//!
//! The source is **the library's module tree**: the root of the crate's
//! library -- `src/lib.rs`, or the `path` its manifest's `[lib]` names --
//! and the file of every module declared beneath it, `mod x;`, as rustc
//! finds it: `x.rs` or `x/mod.rs` beside a root or a `mod.rs`, under the
//! file's own name's directory beside any other, under each inline module
//! it is declared in. That is what a crate that links the library
//! compiles, and nothing else is: not the program's root, `src/main.rs`,
//! nor a module only the program declares, nor a file no module declares
//! -- so a change to any of those moves no epoch of what links the
//! library. A module declared behind `#[cfg(...)]` is read whatever a build
//! turns on; one whose file is not there -- a module no build turns on, or
//! a declaration written inside a macro's input, which the lexical reading
//! counts all the same -- adds no file, and the directory its file would be
//! in is watched, so that the file once written is read. A file `include!`
//! compiles in is read as the including file's own text; a module declared
//! in it is refused, as a `#[path]` module is, one whose `path` a
//! `#[cfg_attr]` sets and one a macro declares: rustc looks for its file
//! where the epoch does not.
//!
//! A module is a top-level module of the library: `x`, with every file of
//! its tree (§5d rule 9), an inline module of the root, or the root itself,
//! [`ROOT`] -- the library's root with what it holds outside its inline
//! modules. A path through the crate's top level to a name that is no
//! module is a path to an item of the root, and reaches the root.
//!
//! What every module compiles with besides its own files is the crate's,
//! [`Crate::shared`]: its manifest, its build script and its `data/`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

use crate::reach::{self, Included};
use crate::{Error, built, files, read};

/// The name of the crate's root among its modules: a keyword, so that no
/// module can have it.
pub const ROOT: &str = "crate";

/// A crate's source, by its modules.
#[derive(Debug)]
pub struct Crate {
    /// Its directory, as the build script reaches it.
    place: PathBuf,
    /// Its modules, by name.
    modules: BTreeMap<String, Module>,
    /// What every module of it compiles with: its manifest, its build
    /// script and the files of its `data/`, in their order.
    shared: Vec<PathBuf>,
    /// The directory each module it declares and has no file of would
    /// have its file in, or the nearest above it that is there.
    awaited: BTreeSet<PathBuf>,
    /// What reaches what.
    graph: Graph<String>,
}

/// One module of a crate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Module {
    /// Its files and the files they compile in, in their order.
    pub files: BTreeSet<PathBuf>,
    /// The modules of the crate it reaches directly, or that reach it back
    /// through an `impl` of its.
    pub reaches: BTreeSet<String>,
    /// The crates it links that its code names, as the crate's manifest
    /// names them.
    pub names: BTreeSet<String>,
}

/// What a closure over a crate's modules reached.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Closure {
    /// The modules, in their names' order.
    pub modules: BTreeSet<String>,
    /// The crates they name, as the crate's manifest names them.
    pub crates: BTreeSet<String>,
    /// Their files and the files they compile in, in their order.
    pub files: BTreeSet<PathBuf>,
}

impl Crate {
    /// The crate at `place`, the root of whose library is `library` from
    /// there, which links `linked` -- the names its manifest's
    /// `[dependencies]` give, by which its code names them with `-` written
    /// `_`. `identifier`: [`reach::read`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] for a file or directory that cannot be read -- the
    /// library's root among them -- [`Error::Unfollowed`] for an include of
    /// a form no epoch can follow.
    pub fn read(
        place: &Path,
        library: &Path,
        linked: &[String],
        identifier: Option<&str>,
    ) -> Result<Self, Error> {
        let (found, awaited) = reading(place, library, identifier)?;
        let known: BTreeSet<String> = found.keys().cloned().collect();
        let spelled: BTreeMap<String, &String> = linked
            .iter()
            .map(|name| (name.replace('-', "_"), name))
            .collect();
        let place_of = |top: &String| {
            if known.contains(top) {
                top.clone()
            } else {
                ROOT.to_owned()
            }
        };
        let mut modules: BTreeMap<String, Module> = BTreeMap::new();
        let mut completed: Vec<(String, String)> = Vec::new();
        for (name, (mut module, found)) in found {
            module.reaches.extend(found.top.iter().map(place_of));
            if found.everything {
                module.reaches.extend(known.iter().cloned());
            }
            module.names.extend(
                found
                    .leading
                    .iter()
                    .filter_map(|leading| spelled.get(leading).map(|name| (*name).clone())),
            );
            for other in &found.completes {
                completed.push((place_of(other), name.clone()));
            }
            if found.completes_all {
                completed.extend(known.iter().map(|other| (other.clone(), name.clone())));
            }
            modules.insert(name, module);
        }
        for (completed, by) in completed {
            if let Some(module) = modules.get_mut(&completed) {
                module.reaches.insert(by);
            }
        }
        for module in modules.values_mut() {
            module.reaches.retain(|other| known.contains(other));
        }

        let mut shared = Vec::new();
        for own in ["Cargo.toml", "build.rs"] {
            let path = place.join(own);
            if path.is_file() {
                shared.push(path);
            }
        }
        let data = place.join("data");
        if data.is_dir() {
            shared.extend(files(&data)?);
        }

        let mut builder = Builder::new();
        for (name, module) in &modules {
            builder.node(name.clone());
            for other in &module.reaches {
                builder.node(other.clone()).edge(
                    name.clone(),
                    Relation::Requires(Strength::Hard),
                    other.clone(),
                    "",
                );
            }
        }
        let graph = built(builder, place)?;
        Ok(Self {
            place: place.to_path_buf(),
            modules,
            shared,
            awaited,
            graph,
        })
    }

    /// Its directory, as the build script reaches it.
    #[must_use]
    pub fn place(&self) -> &Path {
        &self.place
    }

    /// Its modules, by name.
    #[must_use]
    pub fn modules(&self) -> &BTreeMap<String, Module> {
        &self.modules
    }

    /// What every module of it compiles with: its manifest, its build
    /// script and the files of its `data/`, in their order.
    #[must_use]
    pub fn shared(&self) -> &[PathBuf] {
        &self.shared
    }

    /// The modules `entries` reach, themselves among them, and the crates
    /// those name.
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchModule`] for an entry that is no module of the crate:
    /// an entry that names nothing reaches nothing, and its epoch would
    /// stand still under every change.
    pub fn closure(&self, entries: &[&str]) -> Result<Closure, Error> {
        let mut starts = Vec::new();
        for entry in entries {
            let Some(node) = self.graph.node(&(*entry).to_owned()) else {
                return Err(Error::NoSuchModule {
                    place: self.place.clone(),
                    entry: (*entry).to_owned(),
                });
            };
            starts.push(node);
        }
        let reached: BTreeSet<String> = self
            .graph
            .closure(&starts, Direction::Dependencies, |_| true)
            .into_iter()
            .map(|node| self.graph[node].clone())
            .collect();
        let mut closure = Closure::default();
        for (_, module) in self
            .modules
            .iter()
            .filter(|(name, _)| reached.contains(*name))
        {
            closure.crates.extend(module.names.iter().cloned());
            closure.files.extend(module.files.iter().cloned());
        }
        closure.modules = reached;
        Ok(closure)
    }

    /// Every file of the crate an epoch of all of it is made of: each
    /// module's, then what they share.
    #[must_use]
    pub fn files(&self) -> BTreeSet<PathBuf> {
        self.modules
            .values()
            .flat_map(|module| module.files.iter().cloned())
            .chain(self.shared.iter().cloned())
            .collect()
    }

    /// Every place a change of which changes what this crate is read as:
    /// each file of its modules and what they include, what they share --
    /// its `data/` by the directory, so that a file added is seen -- and
    /// where the file of a module it declares and has none of would be.
    #[must_use]
    pub fn watched(&self) -> BTreeSet<PathBuf> {
        let data = self.place.join("data");
        let mut watched: BTreeSet<PathBuf> = self
            .files()
            .into_iter()
            .filter(|path| !path.starts_with(&data))
            .collect();
        if data.is_dir() {
            watched.insert(data);
        }
        watched.extend(self.awaited.iter().cloned());
        watched
    }

    /// The crates any module of it names.
    #[must_use]
    pub fn names(&self) -> BTreeSet<String> {
        self.modules
            .values()
            .flat_map(|module| module.names.iter().cloned())
            .collect()
    }
}

/// What [`reading`] finds: each module of the crate with what its files
/// reach, and the places awaited ([`Crate::watched`]).
type Found = (
    BTreeMap<String, (Module, reach::Reached)>,
    BTreeSet<PathBuf>,
);

/// Each module of the crate at `place` -- its files and what they include
/// -- with what its files reach, read from the library's root, `library`
/// from there, and the file of every module declared beneath it.
fn reading(place: &Path, library: &Path, identifier: Option<&str>) -> Result<Found, Error> {
    let mut found: BTreeMap<String, (Module, reach::Reached)> = BTreeMap::new();
    let mut awaited = BTreeSet::new();
    // Each file left to read, with the path of modules it is the file of
    // and whether the files of the modules it declares are beside it.
    let mut left: Vec<(PathBuf, Vec<String>, bool)> =
        vec![(normal(&place.join(library)), Vec::new(), true)];
    let mut seen = BTreeSet::new();
    while let Some((file, path, beside)) = left.pop() {
        if !seen.insert(file.clone()) {
            continue;
        }
        let text = String::from_utf8_lossy(&read(&file)?).into_owned();
        let mut reached = reach::read(&text, path.len(), identifier);
        let directory = file.parent().unwrap_or(place);
        let beneath = if beside {
            directory.to_path_buf()
        } else {
            directory.join(file.file_stem().unwrap_or_default())
        };
        for declared in std::mem::take(&mut reached.declared) {
            let mut module = path.clone();
            module.extend(declared.within.iter().cloned());
            module.push(declared.name.clone());
            match declared_file(&beneath, &declared) {
                Ok((child, beside)) => left.push((child, module, beside)),
                Err(would_be) => {
                    awaited.insert(nearest(&would_be));
                }
            }
        }
        let unit = path.first().cloned().unwrap_or_else(|| ROOT.to_owned());
        let inline = std::mem::take(&mut reached.inline);
        for (name, reached) in std::iter::once((unit, reached)).chain(inline) {
            let (unit, into) = found.entry(name).or_default();
            unit.files.insert(file.clone());
            compiled_in(place, (&file, reached), identifier, unit, into)?;
        }
    }
    Ok((found, awaited))
}

/// What the file `file` compiles in, as `reached` says, taken into the
/// module `unit` and what it reaches, `into`: each file it includes, and of
/// one `include!` compiles in as code what that reaches and includes in
/// turn, its text read as deep below the crate's root as the `include!`
/// stands. A module such a file declares is refused: its file is not where
/// the epoch looks for it (a `#[path]` module's is not either).
fn compiled_in(
    place: &Path,
    (file, reached): (&Path, reach::Reached),
    identifier: Option<&str>,
    unit: &mut Module,
    into: &mut reach::Reached,
) -> Result<(), Error> {
    let mut left = vec![(file.to_path_buf(), reached)];
    let mut seen = BTreeSet::new();
    while let Some((from, mut reached)) = left.pop() {
        let directory = from.parent().unwrap_or(place);
        let code = std::mem::take(&mut reached.code);
        // Each file it includes, but code, which is read below: once.
        for included in &reached.included {
            if code.iter().any(|(_, code)| code == included) {
                continue;
            }
            if let Some(path) = followed(place, directory, &from, included)? {
                unit.files.insert(path);
            }
        }
        for (depth, included) in code {
            let Some(path) = followed(place, directory, &from, &included)? else {
                continue;
            };
            unit.files.insert(path.clone());
            if !seen.insert(path.clone()) {
                continue;
            }
            let text = String::from_utf8_lossy(&read(&path)?).into_owned();
            let mut compiled = reach::read(&text, depth, identifier);
            if let Some(declared) = compiled.declared.first() {
                return Err(Error::DeclaredInIncluded {
                    module: declared.name.clone(),
                    path,
                });
            }
            for inline in std::mem::take(&mut compiled.inline).into_values() {
                left.push((path.clone(), inline));
            }
            left.push((path, compiled));
        }
        merge(into, reached);
    }
    Ok(())
}

/// The file of the module `declared` in a file whose modules' files are
/// under `beneath`, and whether the files of the modules it declares are
/// beside it: `<name>.rs`, or `<name>/mod.rs`, under each inline module it
/// is declared in, as rustc looks for them. Where neither is there, `Err`
/// with the directory it would be in.
fn declared_file(beneath: &Path, declared: &reach::Declared) -> Result<(PathBuf, bool), PathBuf> {
    let mut directory = beneath.to_path_buf();
    for inline in &declared.within {
        directory.push(inline);
    }
    let own = directory.join(format!("{}.rs", declared.name));
    if own.is_file() {
        return Ok((own, false));
    }
    let its_directory = directory.join(&declared.name).join("mod.rs");
    if its_directory.is_file() {
        return Ok((its_directory, true));
    }
    Err(directory)
}

/// `directory`, or the nearest directory above it that is there: what is
/// watched for a file not yet written beneath it.
fn nearest(directory: &Path) -> PathBuf {
    directory
        .ancestors()
        .find(|above| above.is_dir())
        .unwrap_or(directory)
        .to_path_buf()
}

/// What one reading adds to what was found of a module before: a module of
/// several files reaches what each of them does.
fn merge(into: &mut reach::Reached, found: reach::Reached) {
    into.top.extend(found.top);
    into.everything |= found.everything;
    into.completes.extend(found.completes);
    into.completes_all |= found.completes_all;
    into.leading.extend(found.leading);
}

/// The file an include names, from the file `file` in `directory` of the
/// crate at `place`; none for one the crate's build script writes.
fn followed(
    place: &Path,
    directory: &Path,
    file: &Path,
    included: &Included,
) -> Result<Option<PathBuf>, Error> {
    let path = match included {
        Included::Beside(path) => normal(&directory.join(path)),
        Included::InCrate(path) => normal(&place.join(path.trim_start_matches('/'))),
        Included::Generated => return Ok(None),
        Included::Unfollowed(form) => {
            return Err(Error::Unfollowed {
                path: file.to_path_buf(),
                form: form.clone(),
            });
        }
    };
    // Read here, so that a file it names but cannot be read stops the
    // build where the include is, rather than when its hash is asked.
    read(&path)?;
    Ok(Some(path))
}

/// A path with `.` gone and each `..` taking the name before it, where
/// there is one: the same file named the same way from wherever it is
/// included.
#[must_use]
pub fn normal(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if matches!(parts.last(), Some(Component::Normal(_))) => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}
