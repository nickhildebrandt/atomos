// SPDX-License-Identifier: Apache-2.0

//! What invalidates a module's cached results, worked out rather than typed.
//!
//! §13 says a behavioural change to a module must not be served from the
//! cache. That used to be a number in each module, raised by hand — and a
//! number raised by hand is a number somebody forgets at eleven at night, with
//! a failure that is silent and looks like the code not working. It happened:
//! `apt` gained one line of environment, every module that installs a package
//! produced a different image, and every one of their keys was unchanged.
//!
//! So the number is computed here, at compile time, from the two things that
//! can change what a step produces:
//!
//! 1. **The source this module can reach** — its own file, and every module in
//!    this crate it calls, transitively. A module that calls `crate::apt` is
//!    invalidated by a change to `apt.rs` whether or not anybody noticed.
//! 2. **The foundation underneath all of them** -- every crate this one
//!    links, directly or through another, worked out from the lock and the
//!    manifests rather than listed: of a crate the workspace builds from a
//!    path, its `src/` and its `data/`, and this crate's own `data/`; of a
//!    crate from a registry, its version and checksum as the lock pins it.
//!    A change to how the image tree accepts a write, how the schema
//!    becomes a step, a table the configuration compiles in or a linked
//!    crate's new version changes results in every module at once; a
//!    version bumped of a crate the modules do not link changes none. The
//!    list kept by hand before named the crates of the workspace this one
//!    depends on directly, none beneath them, none of their data and no
//!    version (decision 0159).
//!
//!    **What it does not see**: a file a crate compiles in from outside its
//!    `src/` and `data/` -- `include_str!` of a path elsewhere in the
//!    repository, such as the manual's `SUMMARY.md` that atomos-config's
//!    desktop schema reads -- is in no epoch. None decides a module's
//!    result today. rustc's dep-info names every file a unit compiled, and
//!    the repository model that reads it (research DM-c) closes the gap.
//!
//! Plus the package version, so that a release never serves a cache from
//! another release: that is the only case an operator can be in, since they
//! never change a source file.
//!
//! **No semantics.** This does not know what a change means, and does not try:
//! moving a comment invalidates a module's results. Rebuilding is seconds and
//! a stale layer is a wrong image, so the trade is not close.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_epoch::{START, hash};
use atomos_graph::{Builder, Direction, Graph, Relation, Strength};

/// This crate, as its manifest and the others' name it.
const THIS: &str = "atomos-modules";

/// The workspace's manifest, which says where each of its crates is, from
/// the directory it is in.
const WORKSPACE: &str = "../../Cargo.toml";

/// The workspace's lock, which pins every crate from outside it.
const LOCK: &str = "../../Cargo.lock";

fn main() {
    let modules = Path::new("src");
    println!("cargo:rerun-if-changed=src");
    let underneath = foundation();
    for place in &underneath.places {
        println!("cargo:rerun-if-changed={}", place.display());
    }

    let sources = atomos_epoch::rust_files(modules).unwrap_or_else(|error| unreadable(&error));
    let foundation = underneath.pinned.iter().fold(
        atomos_epoch::of(env!("CARGO_PKG_VERSION"), &underneath.places)
            .unwrap_or_else(|error| unreadable(&error)),
        |carried, pinned| hash(pinned.as_bytes(), carried),
    );

    // What each module's own source hashes to, and which other modules it
    // reaches. `crate::x`, alone or in a `use crate::{x, y}` group, is how one
    // module names another in this crate; a name that is not a module here
    // simply matches nothing.
    let mut own: BTreeMap<String, u64> = BTreeMap::new();
    let mut reaches: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut identifiers: BTreeMap<String, String> = BTreeMap::new();

    // A file is its module's: `src/x.rs`, and every file of `src/x/` --
    // `mod.rs` and the submodules beside it (§5d rule 9) -- is the module
    // `x`, its files hashed in their sorted order, what each reaches joined.
    for file in &sources {
        let Some(stem) = file
            .strip_prefix(modules)
            .ok()
            .and_then(|relative| relative.components().next())
            .and_then(|first| first.as_os_str().to_str())
            .map(|first| first.trim_end_matches(".rs"))
        else {
            continue;
        };
        let bytes = atomos_epoch::read(file).unwrap_or_else(|error| unreadable(&error));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let seed = own.get(stem).copied().unwrap_or(START);
        own.insert(stem.to_owned(), hash(text.as_bytes(), seed));
        reaches
            .entry(stem.to_owned())
            .or_default()
            .extend(reached_in(&text));
        if let Some(id) = declared_id(&text) {
            identifiers.insert(stem.to_owned(), id);
        }
    }

    let reaching = reach_graph(&reaches);
    let mut arms = String::new();
    let mut installing = Vec::new();
    for (stem, id) in &identifiers {
        let mut carried = foundation;
        let reached_by_it = closure(&reaching, stem);
        // Whether its steps can install packages: whether it reaches the one
        // module that does (§5a). Reaching it for anything at all counts — a
        // module that installs only sometimes is one that installs, which is
        // the safe direction (Q-082).
        if reached_by_it.contains(PACKAGE_MODULE) {
            installing.push(format!("{id:?}"));
        }
        // In the generated file, because the first question about a number
        // like this is always "what went into it".
        let _ = writeln!(
            arms,
            "        // {id}: {}",
            reached_by_it.iter().cloned().collect::<Vec<_>>().join(", ")
        );
        for reached in reached_by_it {
            carried = hash(
                reached.as_bytes(),
                hash(
                    &own.get(&reached).copied().unwrap_or_default().to_le_bytes(),
                    carried,
                ),
            );
        }
        // And the module's own name last. Two modules that call each other
        // have one closure and would otherwise have one number -- which is not
        // wrong, since a change to either invalidates both, but a table with
        // two identical rows reads like a mistake.
        carried = hash(id.as_bytes(), carried);

        // With separators, because the generated file is linted like any
        // other: a number this long without them is one clippy refuses.
        let _ = writeln!(arms, "        {id:?} => {},", separated(carried));
    }

    // In the generated file too: which places and which pinned crates the
    // foundation's number is made of.
    let mut made_of = String::new();
    for place in &underneath.places {
        let _ = writeln!(made_of, "// foundation: {}", place.display());
    }
    for pinned in &underneath.pinned {
        let _ = writeln!(made_of, "// pinned: {pinned}");
    }
    let generated = format!(
        "{made_of}\
         /// What invalidates a module's cached results (§13).\n\
         ///\n\
         /// Generated by `build.rs` from the module's own source, everything in\n\
         /// this crate it reaches, the crates underneath and the package version.\n\
         /// A module that is not in the table gets the foundation's own number,\n\
         /// which is still a number that changes when anything under it does.\n\
         pub(crate) fn of(module: atomos_modulekit::module::ModuleId) -> u64 {{\n\
         \x20   match module.word() {{\n{arms}        _ => {},\n    }}\n}}\n\
         \n\
         /// Whether a module's steps can install packages (Q-082): whether it\n\
         /// reaches the package module, worked out here from the same graph as\n\
         /// the epochs. A module that is not in the table is taken to install:\n\
         /// not knowing is not a reason to skip the question.\n\
         pub(crate) fn installs(module: atomos_modulekit::module::ModuleId) -> bool {{\n\
         \x20   !matches!(module.word(), {not_installing})\n}}\n",
        separated(foundation),
        not_installing = not_installing(&identifiers, &installing),
    );
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epochs.rs"), generated).expect("a writable output directory");
}

/// Stop the build over a source this script cannot read (§13): read as
/// nothing, it would keep its number while its contents changed, and every
/// result of the modules that reach it would be served from before the
/// change.
fn unreadable(error: &atomos_epoch::Error) -> ! {
    panic!(
        "{}: {}. The modules' cache epochs are computed from their source, and one that \
         cannot be read is one whose changes would not reach the cache (§13)",
        error.path.display(),
        error.source
    )
}

// The modules a source reaches, by the text of it: shared with the crate's
// tests, which is where the rules for reading it are pinned.
include!("src/reach.rs");

/// The modules of this crate and what each reaches by its source.
fn reach_graph(reaches: &BTreeMap<String, BTreeSet<String>>) -> Graph<String> {
    let mut builder = Builder::new();
    for (module, reached) in reaches {
        builder.node(module.clone());
        for other in reached {
            builder.node(other.clone()).edge(
                module.clone(),
                Relation::Requires(Strength::Hard),
                other.clone(),
                "",
            );
        }
    }
    builder.build().unwrap_or_else(|error| {
        panic!(
            "the modules' reaches make no graph: {}",
            atomos_error::said(&error)
        )
    })
}

/// A module and everything it reaches, transitively, in the names' order.
fn closure(reaching: &Graph<String>, start: &str) -> BTreeSet<String> {
    let start = reaching
        .node(&start.to_owned())
        .into_iter()
        .collect::<Vec<_>>();
    reaching
        .closure(&start, Direction::Dependencies, |_| true)
        .into_iter()
        .map(|node| reaching[node].clone())
        .collect()
}

/// What the foundation is made of.
struct Foundation {
    /// The places whose files it hashes: the `src/` and `data/` of each
    /// crate built from a path that this one links.
    places: Vec<PathBuf>,
    /// The crates from a registry or a repository it links, each as the
    /// lock pins it ([`atomos_epoch::lock::Package::pinned`]).
    pinned: Vec<String>,
}

/// What the modules' results rest on beneath their own source: every crate
/// this one links, directly or through another, as Cargo links them for a
/// build -- the lock's packages and what each depends on, a crate of the
/// workspace taken only at what its own `[dependencies]` name, since the
/// lock lists its tests' and its build script's crates beside them --
/// closed over once by the engine. A crate the workspace builds from a path
/// gives its `src/` and its `data/`, this crate its `data/` alone; a crate
/// from outside, its version, source and checksum as the lock pins them.
/// The manifests of the crates reached are watched, so that a dependency
/// added is a foundation widened.
fn foundation() -> Foundation {
    let workspace = Path::new(WORKSPACE);
    let root = manifest(workspace);
    println!("cargo:rerun-if-changed={WORKSPACE}");
    println!("cargo:rerun-if-changed={LOCK}");
    let lock = atomos_epoch::lock::read(&text_of(Path::new(LOCK))).unwrap_or_else(|error| {
        panic!(
            "{LOCK}: {}. The modules' cache epochs are worked out from what they link (§13)",
            atomos_error::said(&error)
        )
    });
    // The crates of the workspace, by their packages' names: those its
    // manifest gives a path in `[workspace.dependencies]`.
    let ours: BTreeMap<&str, &PathBuf> = root
        .places
        .iter()
        .map(|(name, place)| (root.package(name), place))
        .collect();

    let mut builder = Builder::new();
    for (at, package) in lock.packages.iter().enumerate() {
        builder.node(at);
        let linked: Option<BTreeSet<String>> = ours
            .get(package.name.as_str())
            .filter(|_| package.source.is_none())
            .map(|place| {
                manifest(&workspace.with_file_name(place).join("Cargo.toml"))
                    .linked
                    .iter()
                    .map(|name| root.package(name).to_owned())
                    .collect()
            });
        for dependency in &package.dependencies {
            let Some(to) = lock.resolve(dependency) else {
                panic!(
                    "{LOCK}: {} depends on {dependency}, which the lock does not pin exactly once",
                    package.name
                )
            };
            if linked
                .as_ref()
                .is_none_or(|linked| linked.contains(&lock.packages[to].name))
            {
                builder
                    .node(to)
                    .edge(at, Relation::Requires(Strength::Hard), to, "");
            }
        }
    }
    let crates = builder.build().unwrap_or_else(|error| {
        panic!(
            "the lock's packages make no graph: {}",
            atomos_error::said(&error)
        )
    });
    let this = lock
        .packages
        .iter()
        .position(|package| package.name == THIS && package.source.is_none())
        .and_then(|at| crates.node(&at))
        .unwrap_or_else(|| panic!("{LOCK} pins no {THIS} built from its path"));

    let mut foundation = Foundation {
        places: Vec::new(),
        pinned: Vec::new(),
    };
    for node in crates.closure(&[this], Direction::Dependencies, |_| true) {
        let package = &lock.packages[crates[node]];
        if package.source.is_some() {
            foundation.pinned.push(package.pinned());
            continue;
        }
        let Some(place) = ours.get(package.name.as_str()).copied() else {
            panic!(
                "{LOCK}: {} is built from a path that {WORKSPACE} does not give in \
                 [workspace.dependencies]",
                package.name
            )
        };
        let place = workspace.with_file_name(place);
        println!(
            "cargo:rerun-if-changed={}",
            place.join("Cargo.toml").display()
        );
        if package.name != THIS {
            foundation.places.push(place.join("src"));
        }
        let data = place.join("data");
        if data.is_dir() {
            foundation.places.push(data);
        }
    }
    foundation
}

/// A file of the workspace's, as text; the build stops over one it cannot
/// read.
fn text_of(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|source| {
        unreadable(&atomos_epoch::Error {
            path: path.to_path_buf(),
            source,
        })
    })
}

/// What a manifest of the workspace says of the crates a build links; the
/// build stops over one it cannot read or be sure of.
fn manifest(path: &Path) -> atomos_epoch::manifest::Manifest {
    atomos_epoch::manifest::read(&text_of(path)).unwrap_or_else(|error| {
        panic!(
            "{}: {}. The modules' cache epochs are worked out from what they link (§13)",
            path.display(),
            atomos_error::said(&error)
        )
    })
}

/// The module every other one installs packages through (§5a), by its file.
const PACKAGE_MODULE: &str = "apt";

/// The modules that do **not** install, as a match pattern.
///
/// Written as the exception rather than the rule, so that a module the table
/// does not know falls on the side of asking the archive.
fn not_installing(identifiers: &BTreeMap<String, String>, installing: &[String]) -> String {
    let others: Vec<String> = identifiers
        .values()
        .map(|id| format!("{id:?}"))
        .filter(|id| !installing.contains(id))
        .collect();
    if others.is_empty() {
        // A pattern that matches nothing, so that every module installs.
        "\"\" if false".to_owned()
    } else {
        others.join(" | ")
    }
}

/// The `ID` a module declares, which is the name the cache key uses.
fn declared_id(text: &str) -> Option<String> {
    const DECLARATION: &str = "pub const ID: ModuleId = ModuleId::new(\"";
    let at = text.find(DECLARATION)?;
    let rest = &text[at + DECLARATION.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// A number as Rust wants it written: grouped in threes.
fn separated(value: u64) -> String {
    let digits: Vec<char> = value.to_string().chars().collect();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.iter().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push('_');
        }
        out.push(*digit);
    }
    out
}
