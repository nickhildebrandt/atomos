// SPDX-License-Identifier: Apache-2.0

//! A crate's source as the modules an epoch is made of, and what each
//! reaches: the modules of the crate, closed over on the one dependency
//! model's engine (decision 0159), and the crates it links that their code
//! names.
//!
//! A module is a top-level module of the crate: `src/x.rs`, or every file of
//! `src/x/` (§5d rule 9), an inline module of the root, or the root itself,
//! [`ROOT`] -- `src/lib.rs` with what it holds outside its inline modules. A
//! path through the crate's top level to a name that is no module is a path
//! to an item of the root, and reaches the root.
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
    /// The crate at `place`, which links `linked` -- the names its
    /// manifest's `[dependencies]` give, by which its code names them with
    /// `-` written `_`. `identifier`: [`reach::read`]'s.
    ///
    /// # Errors
    ///
    /// [`Error::Unread`] for a file or directory that cannot be read,
    /// [`Error::Unfollowed`] for an include of a form no epoch can follow.
    pub fn read(place: &Path, linked: &[String], identifier: Option<&str>) -> Result<Self, Error> {
        let found = reading(place, identifier)?;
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

    /// The crates any module of it names.
    #[must_use]
    pub fn names(&self) -> BTreeSet<String> {
        self.modules
            .values()
            .flat_map(|module| module.names.iter().cloned())
            .collect()
    }
}

/// Each module of the crate at `place` -- its files and what they include
/// -- with what its files reach, read from its `src/`.
fn reading(
    place: &Path,
    identifier: Option<&str>,
) -> Result<BTreeMap<String, (Module, reach::Reached)>, Error> {
    let source = place.join("src");
    let mut found: BTreeMap<String, (Module, reach::Reached)> = BTreeMap::new();
    for file in files(&source)? {
        if file.extension().is_none_or(|kind| kind != "rs") {
            continue;
        }
        let (module, depth) = module_of(&source, &file);
        if tests_apart(&source, &file)? {
            // The test module's own file: compiled into its module's tests
            // alone, it reaches nothing of the build's, as the inline
            // module does not ([`reach`]).
            let owner = if file.parent() == Some(source.as_path()) {
                ROOT.to_owned()
            } else {
                module
            };
            found.entry(owner).or_default().0.files.insert(file);
            continue;
        }
        let text = String::from_utf8_lossy(&read(&file)?).into_owned();
        let mut reached = reach::read(&text, depth, identifier);
        let directory = file.parent().unwrap_or(place);
        let inline = std::mem::take(&mut reached.inline);
        for (name, reached) in std::iter::once((module, reached)).chain(inline) {
            let (unit, into) = found.entry(name).or_default();
            unit.files.insert(file.clone());
            for included in &reached.included {
                if let Some(path) = followed(place, directory, &file, included)? {
                    unit.files.insert(path);
                }
            }
            merge(into, reached);
        }
    }
    Ok(found)
}

/// Whether `file`, below `source`, is a test module's file of its own: a
/// `tests.rs` whose module's file -- `mod.rs` beside it or the file named
/// as its folder, in `source` itself `lib.rs` or `main.rs` -- declares it
/// `#[cfg(test)] mod tests;` ([`reach::tests_apart`]).
///
/// # Errors
///
/// [`Error::Unread`] for a module's file that cannot be read.
fn tests_apart(source: &Path, file: &Path) -> Result<bool, Error> {
    let Some(directory) = file
        .parent()
        .filter(|_| file.file_name().is_some_and(|name| name == "tests.rs"))
    else {
        return Ok(false);
    };
    let declaring = if directory == source {
        vec![source.join("lib.rs"), source.join("main.rs")]
    } else {
        vec![directory.join("mod.rs"), directory.with_extension("rs")]
    };
    for path in declaring {
        if path.is_file() && reach::tests_apart(&String::from_utf8_lossy(&read(&path)?)) {
            return Ok(true);
        }
    }
    Ok(false)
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

/// The top-level module a file under `source` is of, and how deep the file
/// is below the root: `lib.rs` and `main.rs` the root at 0, `x.rs` and
/// `x/mod.rs` the module `x` at 1, `x/y.rs` the module `x` at 2.
fn module_of(source: &Path, file: &Path) -> (String, usize) {
    let parts: Vec<String> = file
        .strip_prefix(source)
        .unwrap_or(file)
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    let first = parts.first().map_or("", String::as_str);
    if parts.len() == 1 && matches!(first, "lib.rs" | "main.rs") {
        return (ROOT.to_owned(), 0);
    }
    let in_its_directory = parts.len() > 1 && parts.last().is_some_and(|last| last == "mod.rs");
    (
        first.trim_end_matches(".rs").to_owned(),
        parts.len() - usize::from(in_its_directory),
    )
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
