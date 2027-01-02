// SPDX-License-Identifier: Apache-2.0

//! What the build scripts share to work out a cache epoch from source
//! (§13): which source can change a result, worked out rather than listed,
//! and the one framed SHA-256 over it (decision 0007: an epoch is part of
//! every key a result is kept and shared under, so it is a hash no two
//! sources share; review A2 of the primitivesplan study).
//!
//! An epoch is made of **the modules a result's code reaches** and **the
//! crates beneath them**. A build script names the modules of its crate
//! that make a kind of result -- the engine's step runner, the modules'
//! module -- and the rest is derived: the modules of the crate they reach
//! ([`reach`], [`source`]), closed over on the one dependency model's engine
//! (decision 0159); the crates those modules name, and every crate beneath
//! them as the lock and the manifests say a build links them
//! ([`workspace`]): of a crate of the workspace, every file its library
//! compiles -- the library's module tree, never its program's root or a
//! module only that declares, its `data/`, its manifest and build script,
//! and what its source includes from elsewhere -- and of a crate from a
//! registry, the version, source and checksum the lock pins; the
//! workspace's own manifest, by what it can change of what a crate
//! compiles to ([`workspace::unframed`]), and the toolchain it pins; the
//! features each build root that builds the crate turns on in it and in
//! each crate beneath, as cargo resolves them -- unified across what one
//! build links, so that another member's manifest can change them -- read
//! from the file the CI's driver writes ([`atomos_cargo::resolved`]); and
//! the package version, so that a release never serves another release's
//! results.
//!
//! An epoch is a key of **parts**, as a recipe's is (`atomos_recipe::key`):
//! each part named and a SHA-256, and the epoch the framed SHA-256 of the
//! list -- so that an epoch that moved says which of its parts did, and a
//! build that ran a step again because of it can say which crate's files
//! moved ([`Derived::parts`]).
//!
//! `atomos-engine`'s build script works out what invalidates a kept step, a
//! block, an index and a recipe's result;
//! `atomos-test-image`'s a kept test image; `atomos-modules'` each module's;
//! `atomos-scan`'s the reduced form of its feeds; `atomos-composition`'s
//! each kind's realiser's (decision 0275 point 7). They share this crate, a
//! build-dependency crate (§5d rule 8), only ever under
//! `[build-dependencies]`.
//!
//! **No semantics**: a moved comment changes an epoch. Where a result is a
//! step's, whose code decides it, a rebuild is seconds and a stale result a
//! wrong image. It is not seconds where a result is a compile: OpenZFS's
//! kernel module took 187.8 s against 75.8 s for the whole flagship's build
//! phase once a comment in the systemd module had moved its module's epoch
//! (effectpool, 2026-12-23). So a recipe of the base line is never keyed by
//! an epoch of the code that asks for it: it is keyed by what its build
//! reads (`atomos_recipe::key`), and of code only by the epoch of the code
//! that carries its plan out.
//!
//! What it cannot read or follow is an [`Error`], and the build script that
//! asked stops the build over it with [`stop`], saying which epochs could
//! not be worked out -- read as nothing, a source would keep its epoch while
//! its contents changed.

#![forbid(unsafe_code)]

pub mod reach;
pub mod source;
mod tokens;
pub mod workspace;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_cargo::Unread;
use atomos_cargo::resolved::{self, Resolved};
use atomos_cryptography::digest::{Framed, SHA256, framed};
use atomos_graph::{Builder, Graph};

use crate::source::Crate;
use crate::workspace::Workspace;

/// The file the workspace pins its toolchain in, from the workspace's
/// directory: the compiler and the standard library every result's code is
/// built with.
pub const TOOLCHAIN: &str = "rust-toolchain.toml";

atomos_error::error! {
    /// Why an epoch cannot be worked out.
    #[derive(Debug)]
    pub enum Error {
        /// A file or a directory that cannot be read.
        #[error(transparent)]
        Unread(#[from] Unread),
        /// An include no epoch can follow to a file.
        #[error("{} includes {form}, which names no file an epoch can follow", path.display())]
        Unfollowed {
            /// The file that includes it.
            path: PathBuf,
            /// The include, as written.
            form: String,
        },
        /// A module declared in a file `include!` compiles in: rustc looks for
        /// its file where no epoch does.
        #[error(
            "{} declares the module {module} in code `include!` compiles in, whose file no epoch \
             can find",
            path.display()
        )]
        DeclaredInIncluded {
            /// The file `include!` compiles in.
            path: PathBuf,
            /// The module it declares.
            module: String,
        },
        /// An entry that is no module of its crate.
        #[error("{entry} is no module of the crate at {}", place.display())]
        NoSuchModule {
            /// The crate's directory.
            place: PathBuf,
            /// The entry.
            entry: String,
        },
        /// A manifest the readings refuse.
        #[error("{}", path.display())]
        Cargo {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            why: atomos_cargo_workspace::Error,
        },
        /// The resolved features, which their reading refuses.
        #[error("{}", path.display())]
        Resolved {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            why: atomos_cargo::Error,
        },
        /// A module of one kind of result that reaches a module of another
        /// kind's ([`Epochs::apart`]): a change to either would move both
        /// kinds' epochs.
        #[error(
            "{module} reaches {}, each of which makes another kind of result: a change to one would \
             move the other's epoch, so a module of one kind reaches no module of another (§13)",
            listed(reached)
        )]
        Reaches {
            /// The module that reaches.
            module: String,
            /// The modules of other kinds it reaches, in their names' order.
            reached: BTreeSet<String>,
        },
        /// A lock the one reader of a lock refuses.
        #[error("{}", path.display())]
        Locked {
            /// The lock.
            path: PathBuf,
            /// Why.
            #[source]
            why: atomos_cargo::lock::Malformed,
        },
        /// The workspace's members, which cannot be found as Cargo finds them.
        #[error("the members {} names cannot be found as Cargo finds them", path.display())]
        Members {
            /// The workspace's manifest.
            path: PathBuf,
            /// Why not.
            #[source]
            why: atomos_cargo_workspace::members::Error,
        },
        /// A dependency the lock does not pin exactly once.
        #[error("the lock has {package} depend on {dependency}, which it does not pin exactly once")]
        Unpinned {
            /// The package that depends on it.
            package: String,
            /// The dependency, as the lock names it.
            dependency: String,
        },
        /// A crate the lock builds from a path that the workspace does not give
        /// one.
        #[error(
            "the lock builds {package} from a path that the workspace's manifest does not give in \
             [workspace.dependencies]"
        )]
        NotOurs {
            /// The package.
            package: String,
        },
        /// A graph the one dependency model's engine refuses.
        #[error("what reaches what in {} makes no graph: {why}", place.display())]
        Graph {
            /// Whose.
            place: PathBuf,
            /// The engine's refusal.
            why: String,
        },
        /// No output directory, which cargo gives every build script as
        /// `OUT_DIR`: the build script was run by something else.
        #[error("cargo gave the build script no OUT_DIR to write the epochs' code in")]
        NoOutputDirectory,
        /// The epochs' code, which cannot be written where the crate includes
        /// it.
        #[error("{} cannot be written", path.display())]
        Unwritten {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            why: std::io::Error,
        },
    }
}

/// An epoch: a SHA-256 (decision 0007), since it is part of every key a
/// result is kept and shared under, where a hash two sources could share
/// would serve one source's result for the other's.
pub type Epoch = [u8; SHA256];

/// What one file adds to an epoch: the framed SHA-256 of its path, as the
/// build script names it, and its bytes, each a field -- a file renamed,
/// or bytes moved into the next file, is another epoch.
///
/// # Errors
///
/// [`Error::Unread`].
pub fn of_file(path: &Path) -> Result<Epoch, Error> {
    Ok(framed(
        "atomos epoch file",
        &[path.as_os_str().as_encoded_bytes(), &read(path)?],
    ))
}

/// A file, or every file under a directory, in a fixed order: a hash that
/// depended on the order a directory was read in would differ between
/// machines.
///
/// # Errors
///
/// [`Error::Unread`], for a directory that cannot be listed.
pub fn files(root: &Path) -> Result<Vec<PathBuf>, Error> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries = std::fs::read_dir(&directory).map_err(unread(&directory))?;
        for entry in entries {
            let path = entry.map_err(unread(&directory))?.path();
            if path.is_dir() {
                left.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

/// [`Error::Unread`] of `path`, for a `map_err`: a directory or an entry
/// of it that cannot be read is said, never skipped -- a file left out
/// would keep its epoch while it changed.
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    |source| {
        Error::Unread(Unread {
            path: path.to_path_buf(),
            source,
        })
    }
}

/// A file's bytes.
///
/// # Errors
///
/// [`Error::Unread`].
pub fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(unread(path))
}

/// Writes `code`, what a build script made of its epochs, as the file
/// `name` of the output directory cargo gives the build script as
/// `OUT_DIR`, where the crate includes it: read here, so that a build
/// script reads nothing of its environment itself -- the modules' is held
/// to resolve nothing by the owner table (roadmap M0.263).
///
/// # Errors
///
/// [`Error::NoOutputDirectory`] where cargo gave no `OUT_DIR`, and
/// [`Error::Unwritten`] where the file cannot be written.
pub fn generate(name: &str, code: &str) -> Result<(), Error> {
    written(std::env::var_os("OUT_DIR").as_deref(), name, code)
}

/// [`generate`] into `out`.
fn written(out: Option<&std::ffi::OsStr>, name: &str, code: &str) -> Result<(), Error> {
    let path = Path::new(out.ok_or(Error::NoOutputDirectory)?).join(name);
    std::fs::write(&path, code).map_err(|why| Error::Unwritten { path, why })
}

/// An epoch as a Rust literal of its type, `[u8; 32]`: its bytes in
/// order, each in hexadecimal.
#[must_use]
pub fn literal(epoch: &Epoch) -> String {
    let bytes: Vec<String> = epoch.iter().map(|byte| format!("0x{byte:02x}")).collect();
    format!("[{}]", bytes.join(", "))
}

/// The workspace's manifest from the directory of one of its crates,
/// `crates/<name>/`, which a build script runs in: named, rather than the
/// repository's root, so that what reads it is known (M0.27).
pub const MANIFEST: &str = "../../Cargo.toml";

/// The workspace's directory, where [`MANIFEST`] is: where a build script
/// reads the manifest, the lock and the toolchain from.
#[must_use]
pub fn workspace_directory() -> &'static Path {
    Path::new(MANIFEST).parent().unwrap_or(Path::new(MANIFEST))
}

/// Names as one line, `, ` between them.
fn listed(names: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    let names: Vec<String> = names
        .into_iter()
        .map(|name| name.as_ref().to_owned())
        .collect();
    names.join(", ")
}

/// Stop the build over an epoch that cannot be worked out (§13), `whose`
/// saying whose epochs they are: read as nothing, a source would keep its
/// epoch while its contents changed, and every result made of it would be
/// served from before the change.
///
/// # Panics
///
/// Always: it is how a build script stops the build.
pub fn stop(error: &Error, whose: &str) -> ! {
    panic!(
        "{}. {whose} are worked out from their source and what it links, and one that cannot \
         be is one whose changes would not reach the cache (§13)",
        atomos_error::said(error)
    )
}

/// A graph the builder makes: every graph here is drawn between nodes it
/// was given, but the engine's answer is said, not assumed.
fn built<N: Ord + Clone + std::fmt::Debug + std::fmt::Display>(
    builder: Builder<N>,
    place: &Path,
) -> Result<Graph<N>, Error> {
    builder.build().map_err(|refused| Error::Graph {
        place: place.to_path_buf(),
        why: atomos_error::said(&refused),
    })
}

/// The epochs of one crate's results.
#[derive(Debug)]
pub struct Epochs {
    /// The workspace.
    workspace: Workspace,
    /// The crate whose results they are, read from the build script's own
    /// directory.
    this: Crate,
    /// Its package.
    package: String,
    /// Its package version.
    version: String,
    /// What cargo resolves, as the driver last wrote it down.
    resolved: Resolved,
    /// The hash of the lock and the manifests now, where it is not the
    /// one the resolved features were written from: a stale file.
    stale: Option<u64>,
    /// The crates beneath it read so far, by package.
    beneath: BTreeMap<String, Crate>,
    /// What each file hashed so far adds, by its path.
    hashed: BTreeMap<PathBuf, Epoch>,
}

/// What one epoch is made of, and the number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// The epoch: the framed SHA-256 of its parts, each its name and its
    /// SHA-256, in their order.
    pub epoch: Epoch,
    /// Its parts, each by its name, in their order: `version`, the
    /// package version; `code`, the modules of the crate it takes in, by
    /// their names and files, and what they share; `crate <package>`, each
    /// crate of the workspace beneath, by its files, in their names'
    /// order; `manifest`, the workspace's manifest as
    /// [`workspace::Workspace::manifest`] says it; `toolchain`; `lock`,
    /// each registry's crate beneath as the lock pins it; `features`, the
    /// features each build root that builds the crate turns on in it and
    /// the crates beneath, and where they are stale, the hash of the lock
    /// and the manifests now.
    pub parts: Vec<(String, Epoch)>,
    /// The modules of the crate it takes in, in their names' order.
    pub modules: BTreeSet<String>,
    /// The crates those modules name, by package.
    pub named: BTreeSet<String>,
    /// The crates of the workspace beneath, by package.
    pub ours: BTreeSet<String>,
    /// The crates from a registry beneath, as the lock pins them.
    pub pinned: Vec<String>,
    /// The build roots whose resolved features it takes in: those that
    /// build the crate.
    pub roots: Vec<String>,
}

impl Derived {
    /// The epoch with `name` taken in last: the number a kind of result
    /// named `name` is kept under -- two kinds whose code reaches the same
    /// closure would otherwise have one number, which is not wrong, since
    /// each kind's key has a domain of its own, but a table of equal rows
    /// reads like a mistake.
    #[must_use]
    pub fn with_name(&self, name: &str) -> Epoch {
        framed("atomos epoch named", &[&self.epoch, name.as_bytes()])
    }

    /// What went into the epoch named `name`, as four comment lines of the
    /// file a build script generates -- `// <name> modules: `, `crates: `,
    /// `pinned: ` and `roots: `, each a list -- because the first question about a
    /// number like that is always what went into it. A registry's crate is
    /// said by its name and version; its source and checksum are in the
    /// lock.
    #[must_use]
    pub fn comments(&self, name: &str) -> String {
        format!(
            "// {name} modules: {}\n// {name} crates: {}\n// {name} pinned: {}\n\
             // {name} roots: {}\n",
            listed(&self.modules),
            listed(&self.ours),
            listed(
                self.pinned
                    .iter()
                    .map(|pinned| { pinned.split(' ').take(2).collect::<Vec<_>>().join(" ") })
            ),
            listed(&self.roots),
        )
    }
}

impl Epochs {
    /// The epochs of the crate `package` at `place` -- `""` for a build
    /// script's own, which runs in its crate's directory -- of the
    /// workspace in `root`; `version` its package version, `identifier`
    /// [`reach::read`]'s.
    ///
    /// # Errors
    ///
    /// [`Error`] for what cannot be read, the resolved features among it,
    /// and [`Error::NotOurs`] for a package that is not the workspace's.
    pub fn read(
        root: &Path,
        (place, package): (&Path, &str),
        version: &str,
        identifier: Option<&str>,
    ) -> Result<Self, Error> {
        let workspace = Workspace::read(root)?;
        let (Some(linked), Some(library)) = (workspace.linked(package), workspace.library(package))
        else {
            return Err(Error::NotOurs {
                package: package.to_owned(),
            });
        };
        let this = Crate::read(place, library, linked, identifier)?;
        let path = root.join(resolved::PATH);
        let text = String::from_utf8_lossy(&read(&path)?).into_owned();
        let resolved = resolved::read(&text).map_err(|why| Error::Resolved { path, why })?;
        let now = resolved::inputs(root, workspace.members())?;
        Ok(Self {
            workspace,
            this,
            package: package.to_owned(),
            version: version.to_owned(),
            stale: (now != resolved.inputs).then_some(now),
            resolved,
            beneath: BTreeMap::new(),
            hashed: BTreeMap::new(),
        })
    }

    /// The crate whose results they are.
    #[must_use]
    pub fn this(&self) -> &Crate {
        &self.this
    }

    /// The epoch of what `entries`, modules of the crate, make: its parts
    /// ([`Derived::parts`]) -- the package version, each module they reach
    /// by its name and its files and the files the crate's modules share,
    /// every file each crate of the workspace beneath them compiles, the
    /// workspace's manifest as it can change what they compile to, the
    /// toolchain, each registry's crate beneath as the lock pins it, and,
    /// of each build root that builds the crate, its name and the features
    /// it turns on in the crate and in each crate beneath -- and where the
    /// resolved features are stale, the hash of the lock and the manifests
    /// now -- each a framed SHA-256, and the epoch the framed SHA-256 of
    /// them (decision 0007).
    ///
    /// # Errors
    ///
    /// [`Error::NoSuchModule`] for an entry that is no module of the crate,
    /// and [`Error`] for what cannot be read.
    pub fn of(&mut self, entries: &[&str]) -> Result<Derived, Error> {
        let closure = self.this.closure(entries)?;
        let named: BTreeSet<String> = closure
            .crates
            .iter()
            .map(|linked| self.workspace.package(linked).to_owned())
            .collect();
        let foundation = self.workspace.foundation(&named);

        let mut parts = vec![(
            "version".to_owned(),
            framed("atomos epoch version", &[self.version.as_bytes()]),
        )];
        let mut code = Framed::new("atomos epoch code");
        for name in &closure.modules {
            code.field(name.as_bytes());
        }
        let own: Vec<PathBuf> = closure
            .files
            .iter()
            .chain(self.this.shared())
            .cloned()
            .collect();
        for path in own {
            code.field(&self.file(&path)?);
        }
        parts.push(("code".to_owned(), code.finish()));
        for package in &foundation.ours {
            let files = self.beneath(package)?.files();
            let mut compiled = Framed::new("atomos epoch crate");
            for path in files {
                compiled.field(&self.file(&path)?);
            }
            parts.push((format!("crate {package}"), compiled.finish()));
        }
        let manifest = self.workspace.root().join("Cargo.toml");
        parts.push((
            "manifest".to_owned(),
            framed(
                "atomos epoch manifest",
                &[
                    manifest.as_os_str().as_encoded_bytes(),
                    self.workspace.manifest().as_bytes(),
                ],
            ),
        ));
        let toolchain = self.workspace.root().join(TOOLCHAIN);
        parts.push(("toolchain".to_owned(), self.file(&toolchain)?));
        let mut lock = Framed::new("atomos epoch lock");
        for pinned in &foundation.pinned {
            lock.field(pinned.as_bytes());
        }
        parts.push(("lock".to_owned(), lock.finish()));
        let this = format!("{} {}", self.package, self.version);
        let mut features = Framed::new("atomos epoch features");
        let mut roots = Vec::new();
        for (root, rows) in &self.resolved.roots {
            if !rows.iter().any(|(package, _)| *package == this) {
                continue;
            }
            features.field(root.as_bytes());
            for (package, turned_on) in rows {
                if *package == this || foundation.versions.contains(package) {
                    features
                        .field(package.as_bytes())
                        .field(turned_on.as_bytes());
                }
            }
            roots.push(root.clone());
        }
        if let Some(now) = self.stale {
            features.field(&now.to_le_bytes());
        }
        parts.push(("features".to_owned(), features.finish()));
        let mut carried = Framed::new("atomos epoch");
        for (name, digest) in &parts {
            carried.field(name.as_bytes()).field(digest);
        }
        Ok(Derived {
            epoch: carried.finish(),
            parts,
            modules: closure.modules,
            named,
            ours: foundation.ours,
            pinned: foundation.pinned,
            roots,
        })
    }

    /// The epoch of each module of the crate whose name begins with
    /// `prefix` -- each the code of one kind of result, the realiser of one
    /// kind of resource say -- by the module's name: each made of what that
    /// module reaches, none of which may be another such module, so that a
    /// change to one kind's code moves that kind's epoch alone (decision
    /// 0275 point 7).
    ///
    /// # Errors
    ///
    /// [`Error::Reaches`], naming the first module that reaches another,
    /// and [`Error`] for what cannot be read.
    pub fn apart(&mut self, prefix: &str) -> Result<BTreeMap<String, Derived>, Error> {
        let modules: Vec<String> = self
            .this
            .modules()
            .keys()
            .filter(|name| name.starts_with(prefix))
            .cloned()
            .collect();
        let mut apart = BTreeMap::new();
        for module in modules {
            let derived = self.of(&[&module])?;
            let reached: BTreeSet<String> = derived
                .modules
                .iter()
                .filter(|name| name.starts_with(prefix) && **name != module)
                .cloned()
                .collect();
            if !reached.is_empty() {
                return Err(Error::Reaches { module, reached });
            }
            apart.insert(module, derived);
        }
        Ok(apart)
    }

    /// Every place a change of which changes an epoch worked out so far:
    /// the manifests, the lock, the resolved features and the toolchain,
    /// and what this crate and every crate beneath read so far are read
    /// from ([`Crate::watched`]): the files of their libraries' module
    /// trees and what those include, never a program's root -- so that an
    /// edit of a program beneath runs no build script that reads it again,
    /// unless a module declared has no file yet, whose nearest directory is
    /// watched (cargo watches a directory whole; a file not there it would
    /// take as changed every build) -- and their `data/` by its directory,
    /// so that a file added is seen.
    #[must_use]
    pub fn watched(&self) -> BTreeSet<PathBuf> {
        let mut watched: BTreeSet<PathBuf> = self.workspace.watched().iter().cloned().collect();
        watched.insert(self.workspace.root().join(TOOLCHAIN));
        watched.insert(self.workspace.root().join(resolved::PATH));
        watched.extend(self.this.watched());
        for beneath in self.beneath.values() {
            watched.extend(beneath.watched());
        }
        watched
    }

    /// What the build script tells cargo, a line each: to run it again
    /// when anything [`Epochs::watched`] names changes, and, where the
    /// resolved features are stale, a warning naming the command that
    /// writes them anew -- until it runs, every edit of the lock or a
    /// manifest is a new epoch.
    #[must_use]
    pub fn instructions(&self) -> String {
        let mut said = String::new();
        for watched in self.watched() {
            let _ = writeln!(said, "cargo:rerun-if-changed={}", watched.display());
        }
        if self.stale.is_some() {
            let _ = writeln!(
                said,
                "cargo:warning={} was written from another Cargo.lock or member manifest; the \
                 cache epochs take in every manifest until `{}` writes it anew (\u{a7}13)",
                resolved::PATH,
                resolved::REGENERATE,
            );
        }
        said
    }

    /// A crate of the workspace beneath, read once.
    fn beneath(&mut self, package: &str) -> Result<&Crate, Error> {
        match self.beneath.entry(package.to_owned()) {
            std::collections::btree_map::Entry::Occupied(read) => Ok(read.into_mut()),
            std::collections::btree_map::Entry::Vacant(unread) => {
                let (Some(place), Some(linked), Some(library)) = (
                    self.workspace.place(package),
                    self.workspace.linked(package),
                    self.workspace.library(package),
                ) else {
                    return Err(Error::NotOurs {
                        package: package.to_owned(),
                    });
                };
                Ok(unread.insert(Crate::read(place, library, linked, None)?))
            }
        }
    }

    /// What a file adds, hashed once.
    fn file(&mut self, path: &Path) -> Result<Epoch, Error> {
        if let Some(known) = self.hashed.get(path) {
            return Ok(*known);
        }
        let added = of_file(path)?;
        self.hashed.insert(path.to_path_buf(), added);
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use atomos_cryptography::digest::framed;
    use atomos_graph::{Builder, Relation, Strength};

    use super::{Derived, built, files, generate, listed, literal, of_file, read, stop, written};

    #[test]
    fn a_file_adds_its_path_and_its_bytes_and_files_are_found_in_one_order() {
        // Technique: example-based; oracle: the framing (a file renamed is
        // another input) and a sort independent of the directory's order.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-epoch-")
            .tempdir()
            .expect("a directory of the test's own");
        let root = temporary.path();
        std::fs::create_dir_all(root.join("b/c")).expect("made");
        for (name, text) in [
            ("b/c/d.rs", "d"),
            ("a.rs", "a"),
            ("b/z.rs", "a"),
            ("notes.md", "n"),
        ] {
            std::fs::write(root.join(name), text).expect("written");
        }
        let found: Vec<String> = files(root)
            .expect("found")
            .iter()
            .map(|path| {
                path.strip_prefix(root)
                    .expect("under it")
                    .display()
                    .to_string()
            })
            .collect();
        assert_eq!(found, ["a.rs", "b/c/d.rs", "b/z.rs", "notes.md"]);
        let file = root.join("a.rs");
        assert_eq!(files(&file).expect("found"), std::slice::from_ref(&file));
        let added = of_file(&file).expect("hashed");
        assert_eq!(
            added,
            framed(
                "atomos epoch file",
                &[file.as_os_str().as_encoded_bytes(), b"a"]
            )
        );
        assert_ne!(added, of_file(&root.join("b/z.rs")).expect("hashed"));
    }

    #[test]
    fn a_source_that_cannot_be_read_is_named() {
        // Technique: error guessing; oracle: the message names the path.
        let missing = Path::new("/nonexistent/atomos-epoch");
        let refused = files(missing).expect_err("no such directory");
        assert_eq!(
            refused.to_string(),
            "/nonexistent/atomos-epoch cannot be read"
        );
        assert!(read(missing).is_err());
        assert!(of_file(missing).is_err());
    }

    #[test]
    fn the_epochs_code_is_written_where_cargo_says_or_its_absence_is_said() {
        // Technique: partition (an output directory, none, one that is no
        // directory); oracle: the file read back, and each message.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-epoch-")
            .tempdir()
            .expect("a directory of the test's own");
        let out = temporary.path();
        written(Some(out.as_os_str()), "epoch.rs", "const A: u64 = 1;\n").expect("written");
        assert_eq!(
            std::fs::read_to_string(out.join("epoch.rs")).expect("read back"),
            "const A: u64 = 1;\n"
        );
        let none = written(None, "epoch.rs", "").expect_err("no OUT_DIR");
        assert_eq!(
            none.to_string(),
            "cargo gave the build script no OUT_DIR to write the epochs' code in"
        );
        // A test program is no build script: cargo gives a crate's
        // compilation and its build script an OUT_DIR, never the program a
        // test runs in, and the build scripts' one reader says so.
        assert_eq!(std::env::var_os("OUT_DIR"), None);
        assert_eq!(
            generate("epoch.rs", "").map_err(|error| error.to_string()),
            Err(none.to_string())
        );
        let file = out.join("epoch.rs");
        let refused = written(Some(file.as_os_str()), "epoch.rs", "").expect_err("no directory");
        assert_eq!(
            refused.to_string(),
            format!("{} cannot be written", file.join("epoch.rs").display())
        );
        assert!(std::error::Error::source(&refused).is_some());
    }

    #[test]
    fn an_epoch_is_written_as_a_literal_and_names_as_one_line() {
        // Technique: known answer; oracle: Rust's array expression grammar,
        // thirty-two integer literals in hexadecimal.
        let mut epoch = [0_u8; 32];
        epoch[0] = 0xab;
        epoch[31] = 0x01;
        let written = literal(&epoch);
        assert!(written.starts_with("[0xab, 0x00, "), "{written}");
        assert!(written.ends_with(", 0x00, 0x01]"), "{written}");
        assert_eq!(written.matches(", ").count(), 31);
        assert_eq!(listed(["a", "b"]), "a, b");
        assert_eq!(
            super::workspace_directory().join("Cargo.toml"),
            Path::new(super::MANIFEST)
        );
        assert_eq!(listed(Vec::<String>::new()), "");
    }

    #[test]
    fn what_went_into_an_epoch_is_said_in_four_lines() {
        // Technique: known answer; oracle: the lines the engine's and the
        // modules' tests read back.
        let derived = Derived {
            epoch: [1; 32],
            parts: Vec::new(),
            modules: ["run".to_owned(), "store".to_owned()].into(),
            named: BTreeSet::new(),
            ours: ["atomos-image".to_owned()].into(),
            pinned: vec!["hex 0.4.3 registry 0f".to_owned(), "plain".to_owned()],
            roots: vec!["workspace".to_owned(), "atomos-cli".to_owned()],
        };
        assert_eq!(
            derived.comments("STEPS"),
            "// STEPS modules: run, store\n// STEPS crates: atomos-image\n\
             // STEPS pinned: hex 0.4.3, plain\n// STEPS roots: workspace, atomos-cli\n"
        );
    }

    #[test]
    fn each_kind_of_result_takes_its_own_number_from_one_epoch() {
        // Technique: known answer and equivalence; oracle: the one framed
        // SHA-256, the name taken in last -- what the engine's and the
        // modules' build scripts write for each kind, which a test run does
        // not always build anew.
        let derived = Derived {
            epoch: [1; 32],
            parts: Vec::new(),
            modules: BTreeSet::new(),
            named: BTreeSet::new(),
            ours: BTreeSet::new(),
            pinned: Vec::new(),
            roots: Vec::new(),
        };
        assert_eq!(
            derived.with_name("STEPS"),
            framed("atomos epoch named", &[&[1; 32], b"STEPS"])
        );
        assert_ne!(derived.with_name("STEPS"), derived.with_name("BLOCKS"));
    }

    #[test]
    fn a_graph_the_engine_refuses_is_said_with_whose_it_is() {
        // Technique: error guessing; oracle: atomos-graph's refusal of an
        // edge to a node it was not given.
        let mut builder: Builder<String> = Builder::new();
        builder.node("a".to_owned()).edge(
            "a".to_owned(),
            Relation::Requires(Strength::Hard),
            "b".to_owned(),
            "",
        );
        let refused = built(builder, Path::new("crates/x")).expect_err("a dangling edge");
        assert!(
            atomos_error::said(&refused)
                .starts_with("what reaches what in crates/x makes no graph: the edge"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    #[should_panic(
        expected = "/nowhere cannot be read: No such file or directory (os error 2). The tests' epochs are worked out"
    )]
    fn a_build_script_stops_over_an_epoch_it_cannot_work_out() {
        // Technique: example-based; oracle: §13 -- the build stops, naming
        // what could not be read and whose epochs they are.
        let refused = read(Path::new("/nowhere")).expect_err("no such file");
        stop(&refused, "The tests' epochs");
    }
}
