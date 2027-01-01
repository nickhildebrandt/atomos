// SPDX-License-Identifier: Apache-2.0

//! `modules.dep`: every module of a kernel's tree, by its place below the
//! module directory, and every module it needs -- its needs' needs among
//! them -- as `depmod` worked them out from the symbols each uses (`depmod(8)`,
//! `modules.dep(5)`). One line a module, `<path>: <path> <path> ...`, what
//! is needed deepest last: loaded from the end of its list, each finds what
//! it needs already there.
//!
//! Read strictly: the file is `depmod`'s, never a person's, and a line it
//! would not write is a tree something else changed. Each module once, each
//! place relative to the module directory and a module object, every module
//! a line needs a line of its own.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Name, module_path};

/// The file's name in the kernel's module directory.
pub const FILE: &str = "modules.dep";

/// One module of the tree, as its line says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Its place below the kernel's module directory.
    pub path: String,
    /// The places of the modules it needs, as written: the deepest last.
    pub needs: Vec<String>,
}

impl Module {
    /// Its name.
    #[must_use]
    pub fn name(&self) -> Name {
        Name::of_path(&self.path)
    }
}

/// A kernel's `modules.dep`, in the order of its lines.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dependencies {
    modules: Vec<Module>,
    by_name: BTreeMap<Name, usize>,
}

atomos_error::error! {
    /// Why a text is no `modules.dep`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line has no `:` after its module's place.
        #[error("line {line} of modules.dep has no ':' after its module's place")]
        Unseparated {
            /// The line, from 1.
            line: usize,
        },
        /// A place is no module's place below the module directory.
        #[error(
            "line {line} of modules.dep names {path:?}, which is no module object below the module \
             directory"
        )]
        NoModule {
            /// The line, from 1.
            line: usize,
            /// The place as written.
            path: String,
        },
        /// A module has a second line.
        #[error("line {line} of modules.dep names the module {name} a second time")]
        Twice {
            /// The line, from 1.
            line: usize,
            /// The module.
            name: Name,
        },
        /// A module a line needs has no line of its own.
        #[error("line {line} of modules.dep needs {path}, which has no line of its own")]
        Unlisted {
            /// The line, from 1.
            line: usize,
            /// The place needed.
            path: String,
        },
    }
}

/// Read a `modules.dep`.
///
/// # Errors
///
/// [`Error`] for a line without its `:`, a place that is no module object
/// below the module directory, a module named twice, or one needed that has
/// no line of its own. An empty line is none.
pub fn read(input: &str) -> Result<Dependencies, Error> {
    let mut dependencies = Dependencies::default();
    let mut lines = Vec::new();
    for (at, line) in input.lines().enumerate() {
        let line_number = at + 1;
        if line.trim().is_empty() {
            continue;
        }
        let (path, needs) = line
            .split_once(':')
            .ok_or(Error::Unseparated { line: line_number })?;
        let path = path.trim();
        let needs: Vec<String> = needs.split_whitespace().map(str::to_owned).collect();
        for place in std::iter::once(path).chain(needs.iter().map(String::as_str)) {
            if !module_path(place) {
                return Err(Error::NoModule {
                    line: line_number,
                    path: place.to_owned(),
                });
            }
        }
        let name = Name::of_path(path);
        if dependencies.by_name.contains_key(&name) {
            return Err(Error::Twice {
                line: line_number,
                name,
            });
        }
        dependencies
            .by_name
            .insert(name, dependencies.modules.len());
        lines.push(line_number);
        dependencies.modules.push(Module {
            path: path.to_owned(),
            needs,
        });
    }
    for (module, line) in dependencies.modules.iter().zip(lines) {
        if let Some(path) = module
            .needs
            .iter()
            .find(|path| dependencies.at(path).is_none())
        {
            return Err(Error::Unlisted {
                line,
                path: path.clone(),
            });
        }
    }
    Ok(dependencies)
}

impl Dependencies {
    /// The module `name` names, if the tree has it as a file.
    #[must_use]
    pub fn module(&self, name: &Name) -> Option<&Module> {
        self.by_name.get(name).map(|at| &self.modules[*at])
    }

    /// The module at `path`, if the tree has one there.
    #[must_use]
    pub fn at(&self, path: &str) -> Option<&Module> {
        self.module(&Name::of_path(path))
            .filter(|module| module.path == path)
    }

    /// Every module, in the order of the file's lines.
    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.modules.iter()
    }

    /// The modules whose places begin with any of `prefixes`, in the order
    /// of the file's lines: those below a directory, or one file by its
    /// place up to its ending.
    pub fn under<'a>(&'a self, prefixes: &'a [&str]) -> impl Iterator<Item = &'a Module> {
        self.modules.iter().filter(|module| {
            prefixes
                .iter()
                .any(|prefix| module.path.starts_with(prefix))
        })
    }

    /// Of these, the modules `names` names and every module each needs, in
    /// the order of the file's lines: a `modules.dep` that holds together
    /// on its own. A name it does not have as a file is passed over.
    #[must_use]
    pub fn restricted(&self, names: &BTreeSet<Name>) -> Self {
        let mut kept: BTreeSet<&str> = BTreeSet::new();
        for module in names.iter().filter_map(|name| self.module(name)) {
            kept.insert(&module.path);
            kept.extend(module.needs.iter().map(String::as_str));
        }
        let mut restricted = Self::default();
        for module in self
            .modules
            .iter()
            .filter(|module| kept.contains(module.path.as_str()))
        {
            restricted
                .by_name
                .insert(module.name(), restricted.modules.len());
            restricted.modules.push(module.clone());
        }
        restricted
    }

    /// The file `depmod` would write for these modules, as [`read`] reads
    /// it back.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for module in &self.modules {
            text.push_str(&module.path);
            text.push(':');
            for need in &module.needs {
                text.push(' ');
                text.push_str(need);
            }
            text.push('\n');
        }
        text
    }
}
