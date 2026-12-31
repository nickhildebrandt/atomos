// SPDX-License-Identifier: Apache-2.0

//! What the workspace's functions name, read from their syntax trees: every
//! item of the crates that has a body -- a function, an associated function
//! or method, a trait's provided method, a constant or a static -- with
//! the paths its body names, and which items those resolve to, as far as a
//! reading without the compiler's name resolution and type inference goes.
//! C-ORACLES-2 asks of it which test functions reach the variable that
//! names the pinned environment, through the helpers of their own crate and
//! the test kit's; each is known by the place of its name, by which the
//! module walk of the programs names the tests it is
//! ([`crate::obsolete::inventory::defined`]) -- the one reading
//! of a test's name, never this one's.
//!
//! A file's place in its crate gives its items' module path, by which a
//! path in a body is resolved: under `src/`
//! the library's (or a program's under `src/bin/`), under `tests/` the
//! test targets' beside it. A test target is a file of `tests/` or a
//! directory with its `main.rs`, a crate of its own that sees its own
//! items and those of the modules every target shares (`tests/common/`).
//! Inline modules nest within a file's module, and an `impl` or a trait
//! puts its type's or its own name before an item's. An item of test code
//! -- under `#[cfg(test)]` or `#[test]`, on it, on a module around it, on
//! the module's declaration or as its file's `#![cfg(test)]` -- and an
//! item of a program, `src/main.rs` or `src/bin/`, only the target that
//! compiles it can name: never another crate, nor the crate's other side.
//! Test code, besides, only test code names: a library's function never
//! calls a helper of its tests, whose method by the same name a value's
//! call would otherwise be taken for (atomos-modules' `zfs::left_out`,
//! whose `holds` is no `backup::programs::tests::Machine::holds`).
//!
//! A body names an item by a path in an expression, a call's callee, a
//! method it calls, or a path in a macro's tokens -- `assert!`, `format!`
//! -- which are read as tokens, since a macro's arguments are no syntax
//! tree. A path is resolved as written in its file:
//! `crate::`, `self::`, `super::` and `Self::` from the module it stands
//! in; a first segment a `use` of the file names, as that `use` names it;
//! a first segment that is a crate of the workspace (`atomos_testkit::`),
//! in that crate's library; any other path of two segments or more, among
//! the items of the file's own crate and side whose path ends with it; a
//! single name, among the items of its own file, of the file's `use`s and
//! of its glob `use`s -- called, or written as a constant is, in capitals;
//! a method called on `self`, among the methods of the same type, and on
//! any other value, among the methods by that name of the types its file
//! names that its target sees, since which type the value is only the
//! compiler knows. A file of `tests/` lies where the module graph of the
//! targets that take it puts it, a `#[path]` among the ways
//! (the test code's reading of it, `test_code::test_modules`): the QEMU
//! tests' modules are each a `#[path]` of their target's root.
//!
//! What the reading cannot see, said: a method called on a value of
//! another crate's type, or of a type its file never names, which only the
//! types say; a function handed on by a bare name (`map(helper)`), which
//! no call shows; a path a macro makes, or an item a `macro_rules!` or
//! `proptest!` body defines, which is no syntax tree; a
//! module a `#[path]` attribute moves within a crate's `src/`; and a
//! re-export of an item under another name. Where two items have one name
//! and path ending, both are taken: what is read is the most a path can
//! name, never less.
//!
//! Two rules ask it. C-ORACLES-2 asks which oracle tests reach the variable
//! that names the pinned environment, backwards from it. The CI's driver
//! asks what each test of its targets reaches ([`reach`]), forwards from it
//! -- the string literals, the crates and the files of every item on its
//! way, told apart by how many of the tests reach the item -- and judges
//! from it which machine tests a change reaches (`atomos_ci::machine_tests`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use syn::visit::Visit;

use crate::syntax::{is_test_function_meta, parsed, place};
use crate::{Finding, Tree};

/// Which of a crate's targets a file is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Side {
    /// The library, or a program of the crate: under `src/`.
    Library,
    /// The test targets beside it, under `tests/`.
    Tests,
}

/// A path a body names, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reference {
    /// A path, its segments as written.
    Path(Vec<String>),
    /// A method called on `self`, by its name.
    OnSelf(String),
    /// A method called on another value, by its name.
    Method(String),
}

impl Reference {
    /// The name the path ends with: what an item it resolves to is named.
    fn name(&self) -> &str {
        match self {
            Self::Path(segments) => segments.last().map_or("", String::as_str),
            Self::OnSelf(name) | Self::Method(name) => name,
        }
    }
}

/// An item of a crate that has a body.
#[derive(Debug)]
pub(crate) struct Item<'t> {
    /// Its crate, by its directory's name.
    pub(crate) krate: &'t str,
    /// Its side.
    side: Side,
    /// Its file.
    pub(crate) file: &'t str,
    /// The target it is compiled into ([`Place::unit`]).
    unit: &'t str,
    /// The module it stands in, from the crate's root as its side reads it.
    module: Vec<String>,
    /// The type or trait it is an item of, where it is one.
    owner: Option<String>,
    /// Its name.
    pub(crate) name: String,
    /// Whether it is a method: a function that takes `self`.
    method: bool,
    /// Whether only the target that compiles it can name it: an item of
    /// test code (`#[cfg(test)]`, `#[test]`, on it or a module around it)
    /// or of a program (`src/main.rs`, `src/bin/`), which no other crate
    /// and no other side of its own links.
    alone: bool,
    /// Whether it is test code: what a build without `cfg(test)` does not
    /// compile, so that no item but test code can name it.
    tested: bool,
    /// What its body names.
    references: Vec<Reference>,
    /// The string literals its body writes, a macro's arguments among them.
    literals: Vec<String>,
}

impl Item<'_> {
    /// Its path: the module, the owner where it has one, and its name.
    fn path(&self) -> impl Iterator<Item = &str> {
        self.module
            .iter()
            .map(String::as_str)
            .chain(self.owner.as_deref())
            .chain(std::iter::once(self.name.as_str()))
    }

    /// Whether its path is `path`, whole or, where `ending`, at its end.
    fn has_path(&self, path: &[String], ending: bool) -> bool {
        let own: Vec<&str> = self.path().collect();
        let fits = |at: usize| {
            own[at..]
                .iter()
                .zip(path)
                .all(|(own, wanted)| *own == wanted.as_str())
        };
        if ending {
            own.len() >= path.len() && fits(own.len() - path.len())
        } else {
            own.len() == path.len() && fits(0)
        }
    }

    /// The item as a finding names it: its crate's name in Rust, then its
    /// path; a test target's, with `tests` after its crate's.
    pub(crate) fn said(&self) -> String {
        let mut said = self.krate.replace('-', "_");
        if self.side == Side::Tests {
            said.push_str("::tests");
        }
        for segment in self.path() {
            said.push_str("::");
            said.push_str(segment);
        }
        said
    }
}

/// A test function: one whose attribute names a test, `#[test]` or a test
/// framework's (`#[tokio::test]`).
#[derive(Debug)]
pub(crate) struct TestFunction {
    /// Its item.
    pub(crate) item: usize,
    /// The line and column of its name, by which the module walk knows the
    /// tests it is ([`crate::obsolete::inventory::defined`]).
    pub(crate) at: (usize, usize),
    /// The line and column of its ignore, where it is ignored as an oracle
    /// (`#[ignore = "an oracle: ..."]`).
    pub(crate) oracle: Option<(usize, usize)>,
    /// Whether it is ignored, for any reason: a measurement, an oracle --
    /// libtest runs it only when asked by name.
    ignored: bool,
}

/// What a path names, normalised: the items of a crate's side whose path
/// is `path`, whole or at its end.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target<'t> {
    /// The crate.
    krate: &'t str,
    /// Its side.
    side: Side,
    /// The path.
    path: Vec<String>,
    /// Whether an item's path need only end with it.
    ending: bool,
}

/// What a file's `use`s name: each name a `use` brings in, with what it
/// names, and each module a glob `use` brings every name of.
#[derive(Debug, Default)]
struct Uses<'t> {
    /// The names, each with every target a `use` of the file gives it.
    named: HashMap<String, Vec<Target<'t>>>,
    /// The glob `use`s' modules.
    globs: Vec<Target<'t>>,
    /// Every name the file writes: a method called on a value is one of a
    /// type the file names.
    mentioned: HashSet<String>,
}

/// Where a file lies in its crate.
#[derive(Debug, Clone)]
struct Place<'t> {
    /// The crate, by its directory's name.
    krate: &'t str,
    /// The side.
    side: Side,
    /// The file.
    file: &'t str,
    /// The module of its items, from its side's root.
    module: Vec<String>,
    /// Whether a path from `crate::` in it names an item's path whole: in a
    /// library's file, whose module paths are the crate's.
    exact: bool,
    /// The target it is compiled into, which sees its own items and those
    /// of every module its side shares: of a test target, its path without
    /// its extension, `<the crate's directory>/tests/<target>`; of a module the test
    /// targets share (`tests/common/`, a directory without a `main.rs`) and
    /// of the library, empty.
    unit: &'t str,
}

/// The modules of the files of the crates' `tests/`, in each test target
/// that takes them ([`crate::test_code::test_modules`]).
type Modules<'t> = BTreeMap<String, Vec<(&'t str, Vec<String>)>>;

/// The place of the file at `path` of `tree`, where it is a crate's Rust
/// of `src/` or `tests/`. A test target is a file of `tests/` or a
/// directory of it with its `main.rs`; a file of `tests/` lies where the
/// module graph of the targets that take it puts it (`modules`), a
/// `#[path]` among the ways: in the one target that takes it, or, where
/// several do, in the modules they share (`tests/common/`); a file no
/// target takes lies in its target's directory where it has one, its
/// modules beneath it, and every other directory of `tests/` is a module
/// the targets share, its files named from `tests/` as a target that
/// declares it names them. Benches and examples are no tests libtest runs
/// in a group, nor helpers of one.
fn placed<'t>(tree: &Tree, path: &'t str, modules: &Modules<'t>) -> Option<Place<'t>> {
    let owner = crate::domains::in_crate(path)?;
    let krate = owner.folder;
    let (directory, below) = owner.within.split_once('/')?;
    let below = below.strip_suffix(".rs")?;
    let mut segments: Vec<String> = below.split('/').map(str::to_owned).collect();
    let last = segments.pop().unwrap_or_default();
    let top = segments.is_empty();
    if last != "mod" && last != "main" && !(top && last == "lib") {
        segments.push(last.clone());
    }
    match directory {
        "src" => {
            let program = segments.first().is_some_and(|first| first == "bin");
            Some(Place {
                krate,
                side: Side::Library,
                file: path,
                module: segments,
                exact: !program,
                unit: "",
            })
        }
        "tests" => {
            if let Some(places) = modules.get(path)
                && let Some((unit, module)) = places.first()
            {
                return Some(Place {
                    krate,
                    side: Side::Tests,
                    file: path,
                    module: module.clone(),
                    exact: false,
                    unit: if places.len() == 1 { unit } else { "" },
                });
            }
            let own = if top {
                Some(&path[..path.len() - ".rs".len()])
            } else {
                let folder = &below[..below.find('/').unwrap_or(below.len())];
                let root = path.len() - below.len() - ".rs".len();
                tree.holds(&format!("{}{folder}/main.rs", &path[..root]))
                    .then(|| &path[..root + folder.len()])
            };
            let module: Vec<String> = match own {
                Some(_) => segments.into_iter().skip(1).collect(),
                None => segments,
            };
            Some(Place {
                krate,
                side: Side::Tests,
                file: path,
                module,
                exact: false,
                unit: own.unwrap_or_default(),
            })
        }
        _ => None,
    }
}

/// Whether `name` is written as a constant or a static is: capitals,
/// digits and underscores, a capital among them.
fn constant_like(name: &str) -> bool {
    name.bytes().any(|byte| byte.is_ascii_uppercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The workspace's items with what they name, read from `tree`.
#[derive(Debug, Default)]
pub(crate) struct Index<'t> {
    /// Every item.
    pub(crate) items: Vec<Item<'t>>,
    /// Every test function.
    pub(crate) tests: Vec<TestFunction>,
    /// Each file's `use`s.
    uses: HashMap<&'t str, Uses<'t>>,
    /// The items of each crate by their names.
    by_name: HashMap<(&'t str, String), Vec<usize>>,
    /// The items of each file by their names.
    by_file: HashMap<(&'t str, String), Vec<usize>>,
    /// The crates of the workspace, by their names in Rust.
    crates: HashMap<String, &'t str>,
    /// The modules of test code a file declares out of line,
    /// `#[cfg(test)] mod tests;`: each by its crate, side and path.
    alone: Vec<(&'t str, Side, Vec<String>)>,
}

impl<'t> Index<'t> {
    /// The items of the crates' Rust in `tree`, and its test functions,
    /// those `oracle` takes for oracles by their ignore's reason marked;
    /// the findings of `rule` for a file it cannot read go into `found`.
    pub(crate) fn read(
        tree: &'t Tree,
        oracle: fn(&str) -> bool,
        rule: &'static str,
        found: &mut Vec<Finding>,
    ) -> Self {
        let mut index = Self::default();
        let modules = crate::test_code::test_modules(tree);
        let files = parsed(
            tree,
            &["crates/"],
            |tree, path| placed(tree, path, &Modules::new()).is_some(),
            rule,
            found,
        );
        // Every crate first, so that a `use` of one is read as its.
        for (path, _) in tree.under(&["crates/"]) {
            if let Some(place) = placed(tree, path, &modules) {
                index
                    .crates
                    .insert(place.krate.replace('-', "_"), place.krate);
            }
        }
        // Every file `parsed` read has its place: it read those alone.
        let files = files
            .into_iter()
            .filter_map(|(path, file)| Some((path, placed(tree, path, &modules)?, file)));
        for (path, place, file) in files {
            let mut reader = Reader {
                index: &mut index,
                place,
                owner: None,
                within: None,
                // A file of test code, `#![cfg(test)]`.
                tested: crate::syntax::is_test(&file.attrs),
                oracle,
                uses: Uses::default(),
                written: String::new(),
            };
            reader.visit_file(&file);
            let uses = reader.uses;
            index.uses.insert(path, uses);
        }
        // An item of a module of test code another file declares.
        let alone = std::mem::take(&mut index.alone);
        for item in &mut index.items {
            let declared = alone.iter().any(|(krate, side, module)| {
                *krate == item.krate && *side == item.side && item.module.starts_with(module)
            });
            item.alone |= declared;
            item.tested |= declared;
        }
        for (at, item) in index.items.iter().enumerate() {
            index
                .by_name
                .entry((item.krate, item.name.clone()))
                .or_default()
                .push(at);
            index
                .by_file
                .entry((item.file, item.name.clone()))
                .or_default()
                .push(at);
        }
        index
    }

    /// The item of `krate`'s library at `path`, where there is one.
    pub(crate) fn item(&self, krate: &str, path: &[String]) -> Option<usize> {
        let name = path.last()?;
        self.by_name
            .get(&(krate, name.clone()))?
            .iter()
            .copied()
            .find(|at| {
                let item = &self.items[*at];
                item.side == Side::Library && item.has_path(path, false)
            })
    }

    /// Every item that reaches `seed` through what the bodies name, each
    /// with the item it names next on its way there; `seed` with itself.
    pub(crate) fn reaching(&self, seed: usize) -> HashMap<usize, usize> {
        let mut naming: HashMap<&str, Vec<(usize, usize)>> = HashMap::new();
        for (at, item) in self.items.iter().enumerate() {
            for (reference, named) in item.references.iter().enumerate() {
                for key in self.keys(item, named) {
                    naming.entry(key).or_default().push((at, reference));
                }
            }
        }
        let mut reached = HashMap::from([(seed, seed)]);
        let mut next = VecDeque::from([seed]);
        while let Some(found) = next.pop_front() {
            let Some(namers) = naming.get(self.items[found].name.as_str()) else {
                continue;
            };
            for (namer, reference) in namers {
                if reached.contains_key(namer) {
                    continue;
                }
                let named = &self.items[*namer].references[*reference];
                if self.resolved(*namer, named).contains(&found) {
                    reached.insert(*namer, found);
                    next.push_back(*namer);
                }
            }
        }
        reached
    }

    /// The names of the items `reference`, of the body of `item`, may
    /// resolve to: the name it ends with, and where it is a single name a
    /// `use` of the file renames, the name the `use` brings in under it.
    fn keys<'a>(&'a self, item: &Item<'_>, reference: &'a Reference) -> Vec<&'a str> {
        let mut keys = vec![reference.name()];
        if let Reference::Path(segments) = reference
            && let [name] = segments.as_slice()
            && let Some(targets) = self
                .uses
                .get(item.file)
                .and_then(|uses| uses.named.get(name))
        {
            keys.extend(
                targets
                    .iter()
                    .filter_map(|target| target.path.last())
                    .map(String::as_str)
                    .filter(|renamed| renamed != name),
            );
        }
        keys
    }

    /// The items `reference`, of the body of the item `of`, resolves to: of
    /// test code, only where `of` is test code itself, since a build
    /// without `cfg(test)` compiles the rest alone.
    fn resolved(&self, of: usize, reference: &Reference) -> Vec<usize> {
        let item = &self.items[of];
        let mut resolved = self.resolved_by_name(item, reference);
        resolved.retain(|at| item.tested || !self.items[*at].tested);
        resolved
    }

    /// The items `reference`, of the body of `item`, names, test code among
    /// them.
    fn resolved_by_name(&self, item: &Item<'t>, reference: &Reference) -> Vec<usize> {
        match reference {
            Reference::OnSelf(name) => self
                .named(item.krate, name)
                .filter(|at| {
                    let method = &self.items[*at];
                    sees(item, method) && method.owner == item.owner
                })
                .collect(),
            Reference::Method(name) => {
                let mentioned = self.uses.get(item.file).map(|uses| &uses.mentioned);
                self.named(item.krate, name)
                    .filter(|at| {
                        let method = &self.items[*at];
                        sees(item, method)
                            && method.method
                            && method.owner.as_ref().is_some_and(|owner| {
                                mentioned.is_some_and(|names| names.contains(owner))
                            })
                    })
                    .collect()
            }
            Reference::Path(segments) => match segments.as_slice() {
                [name] => {
                    let uses = self.uses.get(item.file);
                    let mut found: Vec<usize> = self
                        .by_file
                        .get(&(item.file, name.clone()))
                        .cloned()
                        .unwrap_or_default();
                    for target in uses
                        .and_then(|uses| uses.named.get(name))
                        .into_iter()
                        .flatten()
                    {
                        found.extend(self.found(item, target));
                    }
                    for glob in uses.into_iter().flat_map(|uses| &uses.globs) {
                        let mut target = glob.clone();
                        target.path.push(name.clone());
                        found.extend(self.found(item, &target));
                    }
                    found
                }
                _ => self
                    .normalised(item, segments)
                    .iter()
                    .flat_map(|target| self.found(item, target))
                    .collect(),
            },
        }
    }

    /// The items of `krate` named `name`.
    fn named<'a>(&'a self, krate: &'a str, name: &str) -> impl Iterator<Item = usize> + 'a {
        self.by_name
            .get(&(krate, name.to_owned()))
            .into_iter()
            .flatten()
            .copied()
    }

    /// The items `target` names in the body of `viewer`: of its own crate
    /// and side, those its target sees; of another crate or side, those
    /// their own target alone does not compile.
    fn found(&self, viewer: &Item<'_>, target: &Target<'_>) -> Vec<usize> {
        // A target of no path, a crate alone, names none of its items.
        target
            .path
            .last()
            .into_iter()
            .flat_map(|name| self.named(target.krate, name))
            .filter(|at| {
                let item = &self.items[*at];
                let foreign = item.krate != viewer.krate || item.side != viewer.side;
                item.side == target.side
                    && item.has_path(&target.path, target.ending)
                    && if foreign {
                        !item.alone
                    } else {
                        sees(viewer, item)
                    }
            })
            .collect()
    }

    /// What the path `segments`, of two segments or more, in the body of
    /// `item`, names.
    fn normalised(&self, item: &Item<'t>, segments: &[String]) -> Vec<Target<'t>> {
        let place = Place {
            krate: item.krate,
            side: item.side,
            file: item.file,
            module: item.module.clone(),
            exact: item.side == Side::Library
                && item.module.first().is_none_or(|first| first != "bin"),
            unit: item.unit,
        };
        let uses = self.uses.get(item.file);
        normalise(
            segments,
            &place,
            item.owner.as_deref(),
            &self.crates,
            uses.map(|uses| &uses.named),
        )
    }
}

/// Whether the body of `viewer` can name `item`, of its crate and side:
/// one of its own target, or of a module every target of its side shares.
fn sees(viewer: &Item<'_>, item: &Item<'_>) -> bool {
    viewer.krate == item.krate
        && viewer.side == item.side
        && (item.unit.is_empty() || item.unit == viewer.unit)
}

/// What `segments` name, written in a body or a `use` at `place` within
/// `owner`'s items: absolute where they start from the crate, a module or
/// a type, or another crate of the workspace (`crates`); through a `use`
/// of the file (`named`) where their first segment is one; and otherwise
/// among the items of the place's crate whose paths end with them. A path
/// of another crate -- `std::` -- names nothing of the workspace.
fn normalise<'t>(
    segments: &[String],
    place: &Place<'t>,
    owner: Option<&str>,
    crates: &HashMap<String, &'t str>,
    named: Option<&HashMap<String, Vec<Target<'t>>>>,
) -> Vec<Target<'t>> {
    let Some((first, rest)) = segments.split_first() else {
        return Vec::new();
    };
    let from = |base: Vec<String>, exact: bool| {
        let mut path = base;
        path.extend(rest.iter().cloned());
        vec![Target {
            krate: place.krate,
            side: place.side,
            path,
            ending: !exact,
        }]
    };
    match first.as_str() {
        "crate" => from(Vec::new(), place.exact),
        "self" => from(place.module.clone(), place.exact),
        "Self" => {
            let mut base = place.module.clone();
            base.extend(owner.map(str::to_owned));
            from(base, place.exact)
        }
        "super" => {
            let ups = segments.iter().take_while(|each| *each == "super").count();
            let mut base = place.module.clone();
            base.truncate(base.len().saturating_sub(ups));
            let mut path = base;
            path.extend(segments[ups..].iter().cloned());
            vec![Target {
                krate: place.krate,
                side: place.side,
                path,
                ending: !place.exact,
            }]
        }
        _ => {
            if let Some(targets) = named
                .and_then(|named| named.get(first))
                .filter(|targets| !targets.is_empty())
            {
                return targets
                    .iter()
                    .map(|target| {
                        let mut target = target.clone();
                        target.path.extend(rest.iter().cloned());
                        target
                    })
                    .collect();
            }
            if let Some(krate) = crates.get(first) {
                // A crate alone, `use atomos_testkit::{self as kit}`, is
                // the start of the paths through it.
                return vec![Target {
                    krate,
                    side: Side::Library,
                    path: rest.to_vec(),
                    ending: true,
                }];
            }
            if rest.is_empty() {
                return Vec::new();
            }
            vec![Target {
                krate: place.krate,
                side: place.side,
                path: segments.to_vec(),
                ending: true,
            }]
        }
    }
}

/// The reading of one file into the index.
struct Reader<'i, 't> {
    /// The index read into.
    index: &'i mut Index<'t>,
    /// Where the file lies, its inline modules within it.
    place: Place<'t>,
    /// The type or trait whose items are read.
    owner: Option<String>,
    /// The item whose body is read.
    within: Option<usize>,
    /// Whether what is read is test code.
    tested: bool,
    /// Whether an ignore's reason is an oracle's.
    oracle: fn(&str) -> bool,
    /// The file's `use`s.
    uses: Uses<'t>,
    /// The identifier last read, as written: kept for the next, so that a
    /// name the file mentions again is not written out anew.
    written: String,
}

impl Reader<'_, '_> {
    /// An item named `name` begun, whose body `read` reads; its index.
    fn item(&mut self, name: &syn::Ident, method: bool, read: impl FnOnce(&mut Self)) -> usize {
        let at = self.index.items.len();
        self.index.items.push(Item {
            krate: self.place.krate,
            side: self.place.side,
            file: self.place.file,
            unit: self.place.unit,
            module: self.place.module.clone(),
            owner: self.owner.clone(),
            name: crate::syntax::unraw(name),
            method,
            alone: self.tested || program(&self.place),
            tested: self.tested,
            references: Vec::new(),
            literals: Vec::new(),
        });
        let outer = self.within.replace(at);
        read(self);
        self.within = outer;
        at
    }

    /// `reference` named by the body read, where one is.
    fn names(&mut self, reference: Reference) {
        if let Some(at) = self.within {
            self.index.items[at].references.push(reference);
        }
    }

    /// The string literal `text` written by the body read, where one is.
    fn writes(&mut self, text: String) {
        if let Some(at) = self.within {
            self.index.items[at].literals.push(text);
        }
    }

    /// The `use` tree `tree` read, below the path `prefix`.
    fn used(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        let bring = |reader: &mut Self, alias: String, path: Vec<String>| {
            let targets = normalise(
                &path,
                &reader.place,
                reader.owner.as_deref(),
                &reader.index.crates,
                None,
            );
            reader.uses.named.entry(alias).or_default().extend(targets);
        };
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(crate::syntax::unraw(&path.ident));
                self.used(&path.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                let mut path = prefix.clone();
                if name.ident != "self" {
                    path.push(crate::syntax::unraw(&name.ident));
                }
                let alias = path.last().cloned().unwrap_or_default();
                bring(self, alias, path);
            }
            syn::UseTree::Rename(rename) => {
                let mut path = prefix.clone();
                if rename.ident != "self" {
                    path.push(crate::syntax::unraw(&rename.ident));
                }
                bring(self, crate::syntax::unraw(&rename.rename), path);
            }
            syn::UseTree::Glob(_) => {
                let mut path = prefix.clone();
                // A module's every name: what `path` and a name name.
                path.push(String::new());
                let targets = normalise(
                    &path,
                    &self.place,
                    self.owner.as_deref(),
                    &self.index.crates,
                    None,
                );
                for mut target in targets {
                    target.path.pop();
                    self.uses.globs.push(target);
                }
            }
            syn::UseTree::Group(group) => {
                for each in &group.items {
                    self.used(each, prefix);
                }
            }
        }
    }

    /// The paths `tokens`, a macro's, name: each path called, each of two
    /// segments or more, each single name written as a constant is, and
    /// each method called.
    fn scanned(&mut self, tokens: TokenStream) {
        let tokens: Vec<TokenTree> = tokens.into_iter().collect();
        let mut at = 0;
        while at < tokens.len() {
            match &tokens[at] {
                TokenTree::Group(group) => {
                    self.scanned(group.stream());
                    at += 1;
                }
                TokenTree::Punct(punct) if punct.as_char() == '.' => {
                    if let Some(TokenTree::Ident(name)) = tokens.get(at + 1) {
                        let before = at.checked_sub(1).and_then(|before| tokens.get(before));
                        let on_self =
                            matches!(before, Some(TokenTree::Ident(word)) if word == "self");
                        if called(tokens.get(at + 2)) {
                            let name = crate::syntax::unraw(name);
                            self.names(if on_self {
                                Reference::OnSelf(name)
                            } else {
                                Reference::Method(name)
                            });
                        }
                        at += 2;
                    } else {
                        at += 1;
                    }
                }
                TokenTree::Ident(_) => {
                    let (segments, end) = path_at(&tokens, at);
                    self.uses.mentioned.extend(segments.iter().cloned());
                    let call = called(tokens.get(end)) || separates(&tokens, end);
                    let kept = call
                        || segments.len() > 1
                        || segments.last().is_some_and(|last| constant_like(last));
                    if kept && !segments.is_empty() {
                        self.names(Reference::Path(segments));
                    }
                    at = end.max(at + 1);
                }
                TokenTree::Literal(literal) => {
                    if let syn::Lit::Str(text) = syn::Lit::new(literal.clone()) {
                        self.writes(text.value());
                    }
                    at += 1;
                }
                TokenTree::Punct(_) => at += 1,
            }
        }
    }
}

/// Whether `token` opens a call's arguments: a group in parentheses.
fn called(token: Option<&TokenTree>) -> bool {
    matches!(token, Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis)
}

/// Whether the tokens at `at` are `::`.
fn separates(tokens: &[TokenTree], at: usize) -> bool {
    matches!(
        (tokens.get(at), tokens.get(at + 1)),
        (Some(TokenTree::Punct(first)), Some(TokenTree::Punct(second)))
            if first.as_char() == ':'
                && first.spacing() == Spacing::Joint
                && second.as_char() == ':'
    )
}

/// The path that starts with the word at `at` of `tokens` -- words
/// separated by `::` -- and where it ends: the index of the first token
/// after it. A turbofish's `::` ends it, and is left at the end.
fn path_at(tokens: &[TokenTree], mut at: usize) -> (Vec<String>, usize) {
    let mut segments = Vec::new();
    while let Some(TokenTree::Ident(word)) = tokens.get(at) {
        segments.push(crate::syntax::unraw(word));
        at += 1;
        if separates(tokens, at) && matches!(tokens.get(at + 2), Some(TokenTree::Ident(_))) {
            at += 2;
        } else {
            break;
        }
    }
    (segments, at)
}

/// The segments of `path`, each spelt without a raw identifier's `r#`.
fn segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|segment| crate::syntax::unraw(&segment.ident))
        .collect()
}

/// The attributes of `item`, where it is one whose items have bodies.
fn attributes(item: &syn::Item) -> &[syn::Attribute] {
    match item {
        syn::Item::Fn(function) => &function.attrs,
        syn::Item::Mod(module) => &module.attrs,
        syn::Item::Impl(implementation) => &implementation.attrs,
        syn::Item::Trait(definition) => &definition.attrs,
        syn::Item::Const(constant) => &constant.attrs,
        syn::Item::Static(value) => &value.attrs,
        _ => &[],
    }
}

/// The attributes of `item` of an `impl`, where it has a body.
fn impl_attributes(item: &syn::ImplItem) -> &[syn::Attribute] {
    match item {
        syn::ImplItem::Fn(function) => &function.attrs,
        syn::ImplItem::Const(constant) => &constant.attrs,
        _ => &[],
    }
}

/// Whether `place` is a program's, of `src/main.rs` or `src/bin/`, which
/// no other target links.
fn program(place: &Place<'_>) -> bool {
    place.side == Side::Library
        && place
            .file
            .split_once("/src/")
            .is_some_and(|(_, below)| below == "main.rs" || below.starts_with("bin/"))
}

/// The reason of the ignore among `attributes`, `#[ignore = "<reason>"]`,
/// and where it stands, where there is one.
fn ignore_of(attributes: &[syn::Attribute]) -> Option<(String, (usize, usize))> {
    attributes.iter().find_map(|attribute| {
        let syn::Meta::NameValue(value) = &attribute.meta else {
            return None;
        };
        let syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(reason),
            ..
        }) = &value.value
        else {
            return None;
        };
        value
            .path
            .is_ident("ignore")
            .then(|| (reason.value(), place(attribute.pound_token.span)))
    })
}

/// The name of the type `ty` is, by its path's last segment, where it has
/// one.
fn type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|last| crate::syntax::unraw(&last.ident)),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Reader<'_, '_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let outer = self.tested;
        self.tested |= crate::syntax::is_test(attributes(item));
        syn::visit::visit_item(self, item);
        self.tested = outer;
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let outer = self.tested;
        self.tested |= crate::syntax::is_test(impl_attributes(item));
        syn::visit::visit_impl_item(self, item);
        self.tested = outer;
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if module.content.is_none() && self.tested {
            let mut path = self.place.module.clone();
            path.push(crate::syntax::unraw(&module.ident));
            self.index
                .alone
                .push((self.place.krate, self.place.side, path));
        }
        if module.content.is_some() {
            self.place.module.push(crate::syntax::unraw(&module.ident));
            syn::visit::visit_item_mod(self, module);
            self.place.module.pop();
        }
    }

    fn visit_item_impl(&mut self, implementation: &'ast syn::ItemImpl) {
        let outer = std::mem::replace(&mut self.owner, type_name(&implementation.self_ty));
        syn::visit::visit_item_impl(self, implementation);
        self.owner = outer;
    }

    fn visit_item_trait(&mut self, definition: &'ast syn::ItemTrait) {
        let outer = self.owner.replace(crate::syntax::unraw(&definition.ident));
        syn::visit::visit_item_trait(self, definition);
        self.owner = outer;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        // A function in another's body is no test libtest runs, whatever
        // its attributes say.
        let nested = self.within.is_some();
        let at = self.item(&function.sig.ident, false, |reader| {
            reader.visit_signature(&function.sig);
            reader.visit_block(&function.block);
        });
        if !nested
            && function
                .attrs
                .iter()
                .any(|attribute| is_test_function_meta(&attribute.meta))
        {
            let oracle = ignore_of(&function.attrs)
                .filter(|(reason, _)| (self.oracle)(reason))
                .map(|(_, ignored)| ignored);
            let ignored = function
                .attrs
                .iter()
                .any(|attribute| attribute.path().is_ident("ignore"));
            self.index.tests.push(TestFunction {
                item: at,
                at: place(function.sig.ident.span()),
                oracle,
                ignored,
            });
        }
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        let method = function.sig.receiver().is_some();
        self.item(&function.sig.ident, method, |reader| {
            reader.visit_signature(&function.sig);
            reader.visit_block(&function.block);
        });
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        if let Some(body) = &function.default {
            let method = function.sig.receiver().is_some();
            self.item(&function.sig.ident, method, |reader| {
                reader.visit_signature(&function.sig);
                reader.visit_block(body);
            });
        }
    }

    fn visit_item_const(&mut self, constant: &'ast syn::ItemConst) {
        self.item(&constant.ident, false, |reader| {
            reader.visit_expr(&constant.expr);
        });
    }

    fn visit_item_static(&mut self, value: &'ast syn::ItemStatic) {
        self.item(&value.ident, false, |reader| reader.visit_expr(&value.expr));
    }

    fn visit_impl_item_const(&mut self, constant: &'ast syn::ImplItemConst) {
        self.item(&constant.ident, false, |reader| {
            reader.visit_expr(&constant.expr);
        });
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.used(&item.tree, &mut Vec::new());
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(callee) = &*call.func
            && callee.qself.is_none()
        {
            self.names(Reference::Path(segments(&callee.path)));
            for argument in &call.args {
                self.visit_expr(argument);
            }
        } else {
            syn::visit::visit_expr_call(self, call);
        }
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        let named = segments(&path.path);
        if path.qself.is_none()
            && (named.len() > 1 || named.last().is_some_and(|last| constant_like(last)))
        {
            self.names(Reference::Path(named));
        }
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = crate::syntax::unraw(&call.method);
        self.names(match &*call.receiver {
            syn::Expr::Path(receiver) if receiver.path.is_ident("self") => Reference::OnSelf(name),
            _ => Reference::Method(name),
        });
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, invocation: &'ast syn::Macro) {
        syn::visit::visit_macro(self, invocation);
        self.scanned(invocation.tokens.clone());
    }

    fn visit_lit_str(&mut self, text: &'ast syn::LitStr) {
        self.writes(text.value());
    }

    fn visit_ident(&mut self, name: &'ast proc_macro2::Ident) {
        self.written.clear();
        write!(self.written, "{name}").unwrap_or_default();
        let word = self.written.strip_prefix("r#").unwrap_or(&self.written);
        if !self.uses.mentioned.contains(word) {
            self.uses.mentioned.insert(word.to_owned());
        }
    }
}

/// The id a file the reading of [`reach`] cannot parse is said under: the
/// reading's own, no rule's.
pub const READING: &str = "reach";

/// What the items of one part of a test's reach name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    /// Every string literal their bodies write, a macro's arguments among
    /// them.
    pub literals: BTreeSet<String>,
    /// Every crate, by its directory's name, that one of them is an item
    /// of its library or programs, or whose library a path of their bodies
    /// names -- `atomos_image::gpt::Guid::stored` names `atomos-image`
    /// whatever it resolves to.
    pub crates: BTreeSet<String>,
    /// Every file one of them lies in.
    pub files: BTreeSet<String>,
}

/// A test of a target, and what it reaches through the bodies it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// Its name as libtest names it: its modules within its target, and
    /// its own, as the module walk of the programs reads them
    /// ([`crate::obsolete::inventory::defined`]).
    pub test: String,
    /// The root of its target, as [`reach`] was given it.
    pub root: String,
    /// What the items it reaches that few tests reach name -- at most as
    /// many as [`reach`] was given --, itself among them: what it looks at.
    pub near: Seen,
    /// What every other item it reaches names: the helpers many tests
    /// pass through, of its target, the test kit or another crate.
    pub shared: Seen,
}

/// What each test of the test targets whose roots are the files `roots` of
/// `tree` reaches, in the order of the roots and then of the tests' names:
/// every item its body names, and each item those name, as far as `enters`
/// -- asked of each item's crate, by its directory's name, and its name --
/// lets the reach go into it; what an item at most `few` of the tests reach
/// names is near each of them, the rest shared. A test is each name the
/// module walk gives its function in the root's target, an ignored test
/// none: libtest runs it only when asked by name. A root that is no test
/// target's adds none.
///
/// # Errors
///
/// Each Rust file of the crates that is not Rust the reading can parse,
/// said under [`READING`]: what such a file names cannot be told, so no
/// test's reach can.
pub fn reach(
    tree: &Tree,
    roots: &[&str],
    enters: impl Fn(&str, &str) -> bool,
    few: usize,
) -> Result<Vec<Reach>, Vec<Finding>> {
    let mut found = Vec::new();
    let index = Index::read(tree, |_| false, READING, &mut found);
    if !found.is_empty() {
        return Err(found);
    }
    // A test's names are the module walk's, the one reading of them: one
    // for each module path its target reaches its file by.
    let programs = crate::obsolete::inventory::programs(tree);
    let defined = crate::obsolete::inventory::defined(tree);
    let mut following: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut tests = Vec::new();
    for root in roots {
        let Some((krate, target, _)) = programs
            .get(*root)
            .filter(|(_, target, _)| target.kind == crate::lists::identity::TargetKind::Test)
        else {
            continue;
        };
        let mut of_root = Vec::new();
        for test in index.tests.iter().filter(|test| !test.ignored) {
            let item = &index.items[test.item];
            let names: Vec<&str> = defined
                .get(&(item.file.to_owned(), test.at))
                .into_iter()
                .flatten()
                .filter(|identity| identity.crate_name == *krate && identity.target == *target)
                .map(|identity| identity.test.as_str())
                .collect();
            if names.is_empty() {
                continue;
            }
            let mut reached = HashSet::from([test.item]);
            let mut open = vec![test.item];
            while let Some(current) = open.pop() {
                let next = following
                    .entry(current)
                    .or_insert_with(|| index.following(current));
                for further in next.iter().copied() {
                    let target = &index.items[further];
                    if enters(target.krate, &target.name) && reached.insert(further) {
                        open.push(further);
                    }
                }
            }
            for name in names {
                of_root.push((name.to_owned(), *root, reached.clone()));
            }
        }
        of_root.sort_by(|one, other| one.0.cmp(&other.0));
        tests.extend(of_root);
    }
    let mut reached_by: HashMap<usize, usize> = HashMap::new();
    for (_, _, reached) in &tests {
        for at in reached {
            *reached_by.entry(*at).or_default() += 1;
        }
    }
    Ok(tests
        .into_iter()
        .map(|(test, root, reached)| {
            let (mut near, mut shared) = (Seen::default(), Seen::default());
            for at in reached {
                let many = reached_by.get(&at).is_some_and(|count| *count > few);
                index.saw(at, if many { &mut shared } else { &mut near });
            }
            Reach {
                test,
                root: root.to_owned(),
                near,
                shared,
            }
        })
        .collect())
}

impl Index<'_> {
    /// Every item the body of the item `at` names, each once.
    fn following(&self, at: usize) -> Vec<usize> {
        let mut named: Vec<usize> = self.items[at]
            .references
            .iter()
            .flat_map(|reference| self.resolved(at, reference))
            .collect();
        named.sort_unstable();
        named.dedup();
        named
    }

    /// What the item `at` names, added to `seen`.
    fn saw(&self, at: usize, seen: &mut Seen) {
        let item = &self.items[at];
        seen.files.insert(item.file.to_owned());
        if item.side == Side::Library {
            seen.crates.insert(item.krate.to_owned());
        }
        seen.literals.extend(item.literals.iter().cloned());
        for reference in &item.references {
            if let Reference::Path(segments) = reference
                && segments.len() > 1
            {
                seen.crates.extend(
                    self.normalised(item, segments)
                        .into_iter()
                        .filter(|target| target.side == Side::Library)
                        .map(|target| target.krate.to_owned()),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{Index, Place, Side, constant_like, normalise, placed};
    use crate::{Finding, Tree};

    /// The index of `files`, every test an oracle, and what it could not
    /// read.
    fn indexed(tree: &Tree) -> Index<'_> {
        let mut found = Vec::new();
        let index = Index::read(tree, |_| true, "C-ORACLES-2", &mut found);
        assert_eq!(found, Vec::<Finding>::new());
        index
    }

    /// The tree of `files`.
    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut tree = Tree::new();
        for (path, text) in files {
            tree.insert(*path, text.as_bytes());
        }
        tree
    }

    /// Whether the item named `from` reaches the testkit's `ENVIRONMENT`
    /// in `index`.
    fn reaches(index: &Index<'_>, from: &str) -> bool {
        let seed = index
            .item(
                "atomos-testkit-oracles",
                &["oracle".to_owned(), "ENVIRONMENT".to_owned()],
            )
            .expect("the seed");
        let reached = index.reaching(seed);
        index
            .items
            .iter()
            .enumerate()
            .any(|(at, item)| item.name == from && reached.contains_key(&at))
    }

    /// The test kit's oracle module and its pinned starts, as the cases need
    /// them.
    const KIT: [(&str, &str); 3] = [
        (
            "crates/atomos-testkit-oracles/src/oracle.rs",
            "pub const ENVIRONMENT: &str = \"ATOMOS_ORACLES\";\n\
             pub fn words(program: &str) -> Vec<String> { held(std::env::var_os(ENVIRONMENT), program) }\n\
             fn held(named: Option<String>, program: &str) -> Vec<String> { vec![] }\n\
             pub fn plain(program: &str) -> Vec<String> { held(None, program) }\n",
        ),
        (
            "crates/atomos-testkit-oracles/src/kept.rs",
            "pub fn pinned(program: &str) -> Command { started(crate::oracle::words(program)) }\n\
             fn started(words: Vec<String>) -> Command { command(\"x\") }\n\
             pub struct Kept;\nimpl Kept {\n    pub fn pinned(p: &str) -> Self { Self::of(pinned(p)) }\n    \
             fn of(c: Command) -> Self { Kept }\n    pub fn spawned(&self) { self.go() }\n    \
             fn go(&self) { let _ = super::oracle::words(\"x\"); }\n}\n",
        ),
        (
            "crates/atomos-testkit-oracles/src/journal_files.rs",
            "pub const ENVIRONMENT: [(&str, &str); 1] = [(\"TZ\", \"UTC\")];\n\
             pub fn zoned() -> usize { ENVIRONMENT.len() }\n",
        ),
    ];

    /// Verifies: REQ-CI-6084. Technique: partition (a call by the full
    /// path, through a `use`, a renamed type's and function's `use`, a
    /// crate's renamed `use`, a glob `use`, `crate::`,
    /// `super::`, `Self::`, a method on `self`, a path in a macro's
    /// arguments, a helper of the same file, of `tests/common/`, and of
    /// the crate's library; a constant of another module of one name, a
    /// path of another crate, a method on another value). Oracle:
    /// specification -- Rust's paths as the reference resolves them.
    #[test]
    fn a_path_is_resolved_as_its_file_writes_it() {
        let mut files = KIT.to_vec();
        files.extend([
            (
                "crates/atomos-a/tests/full.rs",
                "fn by_path() { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n\
                 fn by_kept() { let _ = atomos_testkit_oracles::kept::Kept::pinned(\"sh\"); }\n\
                 fn in_a_macro() { assert!(format!(\"{:?}\", atomos_testkit_oracles::oracle::words(\"sh\")).is_empty()); }\n\
                 fn of_another_crate() { std::env::var_os(\"ATOMOS_ORACLES\"); }\n\
                 fn of_the_journal() { atomos_testkit_oracles::journal_files::zoned(); }\n\
                 fn on_another_value(kept: Kept) { kept.spawned(); }\n\
                 fn of_another_crate_s_type(kept: Kept) { kept.go(); }\n",
            ),
            (
                "crates/atomos-a/tests/used.rs",
                "use atomos_testkit_oracles::kept::{pinned, Kept as Keeper};\nuse atomos_testkit_oracles::oracle::*;\n\
                 mod common;\n\
                 fn by_use() { pinned(\"sh\"); }\n\
                 fn by_rename() { Keeper::pinned(\"sh\"); }\n\
                 fn by_glob() { words(\"sh\"); }\n\
                 fn by_constant() { let _ = ENVIRONMENT; }\n\
                 fn by_common() { common::oracle::asked(); }\n\
                 fn by_library() { atomos_a::ran(); }\n\
                 struct Tpm;\nimpl Tpm {\n    fn ran(&self) { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n}\n\
                 fn by_a_method_in_a_macro(tpm: Tpm) { assert!(tpm.ran() == ()); }\n",
            ),
            (
                "crates/atomos-a/tests/common/oracle.rs",
                "pub(crate) fn asked() { let _ = atomos_testkit_oracles::oracle::ENVIRONMENT; }\n",
            ),
            (
                "crates/atomos-a/tests/renamed.rs",
                "use atomos_testkit_oracles::kept::pinned as started;\nuse atomos_testkit_oracles::{self as kit};\n\
                 fn by_a_renamed_function() { started(\"sh\"); }\n\
                 fn by_a_renamed_crate() { kit::kept::pinned(\"sh\"); }\n",
            ),
            (
                "crates/atomos-a/src/lib.rs",
                "pub mod nested;\npub fn ran() { crate::nested::inner::deeper(); }\n\
                 #[cfg(test)]\nmod tests {\n    use super::*;\n    \
                 fn by_super() { super::ran(); }\n    fn by_parent_glob() { ran(); }\n}\n",
            ),
            (
                "crates/atomos-a/src/nested.rs",
                "pub mod inner {\n    pub fn deeper() { Holder::held(); }\n    \
                 struct Holder;\n    impl Holder {\n        fn held() { Self::helper(); }\n        \
                 fn helper() { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n    }\n}\n",
            ),
        ]);
        let tree = tree(&files);
        let index = indexed(&tree);
        for reaching in [
            "by_path",
            "by_kept",
            "in_a_macro",
            "by_use",
            "by_rename",
            "by_glob",
            "by_constant",
            "by_common",
            "by_library",
            "by_super",
            "by_parent_glob",
            "spawned",
            "go",
            "by_a_method_in_a_macro",
            "by_a_renamed_function",
            "by_a_renamed_crate",
        ] {
            assert!(reaches(&index, reaching), "{reaching}");
        }
        for not in [
            "of_another_crate",
            "of_the_journal",
            "zoned",
            "on_another_value",
            "of_another_crate_s_type",
        ] {
            assert!(!reaches(&index, not), "{not}");
        }
    }

    /// A file's place, as `placed` gives it: its path, its side, its
    /// items' module, whether `crate::` names a path whole, and its target.
    type Placed = (
        &'static str,
        Side,
        &'static [&'static str],
        bool,
        &'static str,
    );

    /// Each file's place.
    const PLACES: &[Placed] = &[
        ("crates/a/src/lib.rs", Side::Library, &[], true, ""),
        ("crates/a/src/main.rs", Side::Library, &[], true, ""),
        ("crates/a/src/x/mod.rs", Side::Library, &["x"], true, ""),
        ("crates/a/src/x/y.rs", Side::Library, &["x", "y"], true, ""),
        (
            "crates/a/src/bin/p.rs",
            Side::Library,
            &["bin", "p"],
            false,
            "",
        ),
        (
            "crates/a/src/bin/p/main.rs",
            Side::Library,
            &["bin", "p"],
            false,
            "",
        ),
        (
            "crates/a/src/bin/p/q.rs",
            Side::Library,
            &["bin", "p", "q"],
            false,
            "",
        ),
        (
            "crates/a/tests/u.rs",
            Side::Tests,
            &[],
            false,
            "crates/a/tests/u",
        ),
        (
            "crates/a/tests/t/main.rs",
            Side::Tests,
            &[],
            false,
            "crates/a/tests/t",
        ),
        (
            "crates/a/tests/t/m.rs",
            Side::Tests,
            &["m"],
            false,
            "crates/a/tests/t",
        ),
        (
            "crates/a/tests/common/mod.rs",
            Side::Tests,
            &["common"],
            false,
            "",
        ),
        (
            "crates/a/tests/common/oracle.rs",
            Side::Tests,
            &["common", "oracle"],
            false,
            "",
        ),
    ];

    /// Verifies: REQ-CI-6084. Technique: partition (the library's root, a
    /// module and its `mod.rs`, a program and its modules, a test target's
    /// file, its directory's `main.rs` and module, a module the targets
    /// share; a bench, an example, a build script, a file of no crate).
    /// Oracle: specification -- Cargo's targets, each file of `tests/` and
    /// each directory with a `main.rs` a crate of its own, the module paths
    /// the compiler gives their files, and libtest's test names.
    #[test]
    fn a_file_s_modules_and_target_are_its_place_in_its_crate() {
        let tree = tree(&[
            ("crates/a/tests/t/main.rs", ""),
            ("crates/a/tests/common/mod.rs", ""),
        ]);
        let strings = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        for (path, side, module, exact, unit) in PLACES {
            let place = placed(&tree, path, &super::Modules::new()).expect("a crate's file");
            assert_eq!(
                (
                    place.krate,
                    place.side,
                    place.module,
                    place.exact,
                    place.unit
                ),
                ("a", *side, strings(module), *exact, *unit),
                "{path}"
            );
        }
        for elsewhere in [
            "crates/a/benches/b.rs",
            "crates/a/examples/e.rs",
            "crates/a/build.rs",
            "crates/a/data/x.rs",
            "fuzz/targets/x.rs",
            "crates/a/src/x.txt",
        ] {
            assert!(
                placed(&tree, elsewhere, &super::Modules::new()).is_none(),
                "{elsewhere}"
            );
        }
    }

    /// Verifies: REQ-CI-6084. Technique: partition (a method of the test's
    /// own target, of a module every target shares, and of another target
    /// by the same name; a method of a type the caller's file does not
    /// name; a path into another target's module). Oracle:
    /// specification -- Cargo's targets: each file of `tests/` and each
    /// directory with a `main.rs` a crate of its own, which sees its own
    /// modules and those it declares, never another target's.
    #[test]
    fn a_test_target_sees_its_own_items_and_the_shared_ones_alone() {
        let mut files = KIT.to_vec();
        files.extend([
            (
                "crates/atomos-a/tests/floor.rs",
                "mod common;\nstruct Tpm;\nimpl Tpm {\n    fn ran(&self) { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n}\n\
                 fn by_own(tpm: Tpm) { tpm.ran(); }\nfn by_shared(index: Index) { index.fetched(); }\n",
            ),
            (
                "crates/atomos-a/tests/ssh.rs",
                "struct Reader;\nimpl Reader {\n    fn read(&self) { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n    \
                 fn fetched(&self) {}\n}\nfn by_its_own_reader(reader: Reader) { reader.read(); }\n",
            ),
            (
                "crates/atomos-a/tests/secure/main.rs",
                "mod keys;\nfn by_another_target_s_name(file: File) { file.read(); }\n\
                 fn by_a_type_the_file_does_not_name(thing: Thing) { thing.fetched(); }\n\
                 fn by_its_module() { keys::signed(); }\nfn by_a_path_of_another_target() { ssh::by_its_own_reader(); }\n",
            ),
            (
                "crates/atomos-a/tests/secure/keys.rs",
                "pub(crate) fn signed() { let _ = atomos_testkit_oracles::oracle::ENVIRONMENT; }\n",
            ),
            (
                "crates/atomos-a/tests/common/mod.rs",
                "pub(crate) struct Index;\nimpl Index {\n    pub(crate) fn fetched(&self) { \
                 atomos_testkit_oracles::oracle::words(\"x\"); }\n}\n",
            ),
        ]);
        let tree = tree(&files);
        let index = indexed(&tree);
        for reaching in ["by_own", "by_shared", "by_its_own_reader", "by_its_module"] {
            assert!(reaches(&index, reaching), "{reaching}");
        }
        for not in [
            "by_another_target_s_name",
            "by_a_path_of_another_target",
            "by_a_type_the_file_does_not_name",
        ] {
            assert!(!reaches(&index, not), "{not}");
        }
    }

    /// Verifies: REQ-CI-6084. Technique: partition (capitals, with digits
    /// and underscores; a type's name, a function's, an underscore alone).
    /// Oracle: specification -- Rust's naming conventions (RFC 430).
    #[test]
    fn a_name_in_capitals_is_a_constant_s() {
        for (name, constant) in [
            ("ENVIRONMENT", true),
            ("A_B2", true),
            ("Kept", false),
            ("words", false),
            ("_", false),
            ("_1", false),
        ] {
            assert_eq!(constant_like(name), constant, "{name}");
        }
    }

    /// Verifies: REQ-CI-6084. Technique: partition (an item of test code by
    /// its own attribute, an inline module's, a declared module's and its
    /// file's; a method of test code; a program's of `src/main.rs` and of
    /// `src/bin/`; an item of none of them), each named from its own
    /// target, the crate's test target and another crate. Oracle:
    /// specification -- what cargo compiles into which target: test code
    /// into its own target's test build alone, a program into itself.
    #[test]
    fn an_item_of_test_code_or_of_a_program_is_named_by_its_own_target_alone() {
        let asks = "{ atomos_testkit_oracles::kept::pinned(\"sh\"); }";
        let mut files: Vec<(String, String)> = KIT
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect();
        for (path, text) in [
            (
                "crates/atomos-a/src/lib.rs",
                format!(
                    "#[cfg(test)]\nmod declared;\nmod filed;\npub fn plain() {asks}\n\
                     #[cfg(test)]\npub fn marked() {asks}\npub struct Open;\nimpl Open {{\n    \
                     #[cfg(test)]\n    pub fn held() {asks}\n}}\n#[cfg(test)]\nmod tests {{\n    \
                     pub fn inline() {asks}\n    fn by_its_own() {{ inline(); }}\n}}\n"
                ),
            ),
            (
                "crates/atomos-a/src/declared.rs",
                format!("pub fn outlined() {asks}\n"),
            ),
            (
                "crates/atomos-a/src/filed.rs",
                format!("#![cfg(test)]\npub fn alone() {asks}\n"),
            ),
            (
                "crates/atomos-a/src/main.rs",
                format!("fn programmed() {asks}\nfn by_its_program() {{ programmed(); }}\n"),
            ),
            (
                "crates/atomos-a/src/bin/tool.rs",
                format!("fn tooled() {asks}\n"),
            ),
            (
                "crates/atomos-a/tests/t.rs",
                "fn by_a_test_plain() { atomos_a::plain(); }\n\
                 fn by_a_test_marked() { atomos_a::marked(); }\n\
                 fn by_a_test_inline() { atomos_a::tests::inline(); }\n"
                    .to_owned(),
            ),
            (
                "crates/atomos-b/src/lib.rs",
                "fn by_another_declared() { atomos_a::declared::outlined(); }\n\
                 fn by_another_filed() { atomos_a::filed::alone(); }\n\
                 fn by_another_held() { atomos_a::Open::held(); }\n\
                 fn by_another_program() { atomos_a::programmed(); }\n\
                 fn by_another_tool() { atomos_a::tooled(); }\n"
                    .to_owned(),
            ),
        ] {
            files.push((path.to_owned(), text));
        }
        let pairs: Vec<(&str, &str)> = files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let tree = tree(&pairs);
        let index = indexed(&tree);
        let reaching: Vec<&str> = [
            "by_its_own",
            "by_its_program",
            "by_a_test_plain",
            "by_a_test_marked",
            "by_a_test_inline",
            "by_another_declared",
            "by_another_filed",
            "by_another_held",
            "by_another_program",
            "by_another_tool",
        ]
        .into_iter()
        .filter(|name| reaches(&index, name))
        .collect();
        assert_eq!(
            reaching,
            ["by_its_own", "by_its_program", "by_a_test_plain"]
        );
    }

    /// Verifies: REQ-CI-6084, REQ-CI-6210. Technique: partition (a method
    /// called on a value whose type's name the file writes, a single name
    /// of its file and a path ending among the crate's items, each where an
    /// item of test code alone answers it -- in an inline module, in a
    /// module its file declares as test code -- named from code outside the
    /// tests and from test code). Oracle: specification -- a build without
    /// `cfg(test)` compiles the code outside the tests alone, so that it
    /// names none of the tests' items; the case of atomos-modules'
    /// `zfs::left_out`, taken for a caller of its backup tests' `Machine`,
    /// which listed eleven tests of atomos-manual-build that ask nothing.
    #[test]
    fn code_outside_the_tests_names_none_of_their_items() {
        let mut files = KIT.to_vec();
        files.extend([
            (
                "crates/atomos-a/src/lib.rs",
                "pub mod zfs;\npub mod backup;\n#[cfg(test)]\nmod probes;\n\
                 pub fn helped() { helper(); }\n\
                 pub fn probing(probe: &Probe) { probe.probed(); }\n\
                 #[cfg(test)]\nmod tests {\n    \
                 pub fn helper() { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n    \
                 fn by_its_helper() { helper(); }\n}\n",
            ),
            (
                "crates/atomos-a/src/zfs.rs",
                "pub fn left_out(machine: &Machine) -> bool { machine.holds(\"zfs\") }\n\
                 pub fn ending() { tests::Machine::started(); }\n",
            ),
            (
                "crates/atomos-a/src/backup.rs",
                "#[cfg(test)]\nmod tests {\n    pub(crate) struct Machine;\n    \
                 impl Machine {\n        \
                 pub(crate) fn holds(&self, program: &str) -> bool { Self::started(); true }\n        \
                 pub(crate) fn started() { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n    }\n    \
                 fn by_its_machine(machine: &Machine) { machine.holds(\"zfs\"); }\n}\n",
            ),
            (
                "crates/atomos-a/src/probes.rs",
                "pub struct Probe;\nimpl Probe {\n    \
                 pub fn probed(&self) { atomos_testkit_oracles::kept::pinned(\"sh\"); }\n}\n\
                 fn by_its_probe(probe: &Probe) { probe.probed(); }\n",
            ),
            (
                "crates/atomos-a/src/main.rs",
                "fn sysroot_task() { atomos_a::zfs::left_out(); atomos_a::helped(); }\n",
            ),
        ]);
        let tree = tree(&files);
        let index = indexed(&tree);
        let reaching: Vec<&str> = [
            "left_out",
            "ending",
            "helped",
            "probing",
            "sysroot_task",
            "by_its_helper",
            "by_its_machine",
            "by_its_probe",
        ]
        .into_iter()
        .filter(|name| reaches(&index, name))
        .collect();
        assert_eq!(
            reaching,
            ["by_its_helper", "by_its_machine", "by_its_probe"]
        );
    }

    /// Verifies: REQ-CI-6084. Technique: boundary (a path of no segments,
    /// as `use {self as x};` at a crate's root brings one). Oracle:
    /// specification -- no segment names no item.
    #[test]
    fn a_path_of_no_segments_names_nothing() {
        let place = Place {
            krate: "atomos-a",
            side: Side::Library,
            file: "crates/atomos-a/src/lib.rs",
            module: Vec::new(),
            exact: true,
            unit: "",
        };
        assert_eq!(
            normalise(&[], &place, None, &HashMap::new(), None),
            Vec::new()
        );
    }

    /// Verifies: REQ-CI-6084. Technique: partition (an oracle in a test
    /// target's module, in a library's tests module; a test ignored for
    /// another reason, a test not ignored, an ignore without `#[test]`, a
    /// test whose attributes of a value are a macro's and a doc's, and a
    /// `#[test]` in another function's body, which libtest never runs).
    /// Oracle: specification -- a test function is one whose attribute
    /// names a test, known by the place of its name, and an oracle by its
    /// ignore's reason.
    #[test]
    fn every_test_function_is_read_with_where_it_is_ignored_as_an_oracle() {
        let tree = tree(&[
            (
                "crates/atomos-a/src/x/y.rs",
                "#[cfg(test)]\nmod tests {\n    #[test]\n    #[ignore = \"oracle\"]\n    fn one() {}\n    \
                 #[test]\n    #[ignore = \"other\"]\n    fn two() {}\n    #[ignore = \"oracle\"]\n    \
                 fn three() {}\n    #[test]\n    fn four() {}\n}\n",
            ),
            (
                "crates/atomos-a/tests/t/m.rs",
                "#[test]\n#[ignore = \"oracle\"]\nfn five() {}\n#[test]\n#[doc = concat!(\"a\")]\n\
                 #[doc = \"oracle\"]\nfn six() {}\nfn outer() {\n    #[test]\n    fn inner() {}\n}\n",
            ),
            ("crates/atomos-a/tests/t/main.rs", "mod m;\n"),
        ]);
        let mut found = Vec::new();
        let index = Index::read(
            &tree,
            |reason| reason == "oracle",
            "C-ORACLES-2",
            &mut found,
        );
        let read: Vec<_> = index
            .tests
            .iter()
            .map(|test| (index.items[test.item].name.as_str(), test.at, test.oracle))
            .collect();
        assert_eq!(
            read,
            vec![
                ("one", (5, 8), Some((4, 5))),
                ("two", (8, 8), None),
                ("four", (12, 8), None),
                ("five", (3, 4), Some((2, 1))),
                ("six", (7, 4), None),
            ]
        );
        assert_eq!(found, Vec::<Finding>::new());
    }

    /// The files of a machine test's target, its helpers and the crates
    /// it names, as the cases of [`super::reach`] need them.
    const MACHINE: [(&str, &str); 9] = [
        (
            "crates/atomos-a/tests/machine.rs",
            "#[path = \"machine/floor.rs\"]\nmod floor;\nmod acceptance;\n\
             #[test]\nfn at_root() { helper(); }\nfn helper() { let _ = \"root-literal\"; }\n",
        ),
        (
            "crates/atomos-a/tests/machine/floor.rs",
            "use crate::acceptance::console;\n\
             #[test]\nfn opens() { console::opened(); let _ = atomos_image::gpt::Guid::stored(1); }\n\
             #[test]\nfn alone() { own_helper(); }\n\
             #[test]\n#[ignore = \"a measurement\"]\nfn measured() { own_helper(); }\n\
             fn own_helper() { let _ = \"own-literal\"; super::helper(); }\n\
             fn untested() { let _ = \"never\"; }\n",
        ),
        (
            "crates/atomos-a/tests/acceptance/mod.rs",
            "pub(crate) mod console;\n",
        ),
        (
            "crates/atomos-a/tests/acceptance/console.rs",
            "pub(crate) fn opened() {\n    \
             let _ = format!(\"app-{}.service\", \"de.ts13.atomos.Files\");\n    \
             let _ = atomos_programs::table::FILES;\n    atomos_kit::run();\n}\n",
        ),
        (
            "crates/atomos-a/tests/other.rs",
            "#[test]\nfn elsewhere() { let _ = \"other-literal\"; }\n",
        ),
        ("crates/atomos-programs/src/lib.rs", "pub mod table;\n"),
        (
            "crates/atomos-programs/src/table.rs",
            "pub const FILES: Program = Program { name: \"atomos-files\", needs: &[&THUMBS] };\n\
             pub const THUMBS: Program = Program { name: \"atomos-thumbs\", needs: &[] };\n\
             pub static PROGRAMS: [&Program; 2] = [&FILES, &THUMBS];\n",
        ),
        (
            "crates/atomos-kit/src/lib.rs",
            "pub fn run() { inner(); }\nfn inner() { let _ = \"kit-literal\"; }\n",
        ),
        ("crates/atomos-image/src/lib.rs", "pub mod gpt;\n"),
    ];

    /// The set of `words`.
    fn set(words: &[&str]) -> std::collections::BTreeSet<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-6222. Technique: partition (a test at its
    /// target's root and in a module a `#[path]` moves; an ignored test,
    /// which is none and reaches nothing; an item one test
    /// reaches and one two reach, of its own module, of its target's
    /// helpers, of another crate's library and a constant's need of another;
    /// a literal in a body and in a macro's arguments; a crate named by a
    /// path that resolves to no item; an item `enters` keeps the reach out
    /// of; a second target; a root that is no target's; a function of the
    /// module no test reaches). Oracle: specification -- libtest's test
    /// names and the Rust reference's paths and modules.
    #[test]
    fn a_test_s_reach_is_near_where_few_tests_reach_an_item_and_shared_where_many_do() {
        let tree = tree(&MACHINE);
        let roots = [
            "crates/atomos-a/tests/machine.rs",
            "crates/atomos-a/tests/machine/floor.rs",
            "crates/atomos-a/tests/other.rs",
        ];
        let reached = super::reach(&tree, &roots, |_, _| true, 1).expect("read");
        let named: Vec<(&str, &str)> = reached
            .iter()
            .map(|each| (each.root.as_str(), each.test.as_str()))
            .collect();
        assert_eq!(
            named,
            [
                (roots[0], "at_root"),
                (roots[0], "floor::alone"),
                (roots[0], "floor::opens"),
                (roots[2], "elsewhere")
            ]
        );
        let [at_root, alone, opens, elsewhere] =
            <&[super::Reach; 4]>::try_from(reached.as_slice()).expect("four tests");
        // `helper`, at the root, is reached by two tests: shared at one.
        assert_eq!(
            at_root.near,
            super::Seen {
                files: set(&["crates/atomos-a/tests/machine.rs"]),
                ..super::Seen::default()
            }
        );
        assert_eq!(at_root.shared.literals, set(&["root-literal"]));
        assert_eq!(alone.near.literals, set(&["own-literal"]));
        assert_eq!(alone.shared.literals, set(&["root-literal"]));
        assert_eq!(
            alone.shared.files,
            set(&["crates/atomos-a/tests/machine.rs"])
        );
        assert_eq!(
            opens.near.literals,
            set(&[
                "app-{}.service",
                "de.ts13.atomos.Files",
                "atomos-files",
                "atomos-thumbs",
                "kit-literal"
            ])
        );
        assert_eq!(
            opens.near.crates,
            set(&["atomos-image", "atomos-kit", "atomos-programs"])
        );
        assert_eq!(
            opens.near.files,
            set(&[
                "crates/atomos-a/tests/acceptance/console.rs",
                "crates/atomos-a/tests/machine/floor.rs",
                "crates/atomos-kit/src/lib.rs",
                "crates/atomos-programs/src/table.rs"
            ])
        );
        assert_eq!(opens.shared, super::Seen::default());
        assert_eq!(elsewhere.near.literals, set(&["other-literal"]));
        // At two, the root's helper is near both tests that reach it; kept
        // out of the kit's inner function, and of every constant of the
        // table but the one named.
        let kept = super::reach(
            &tree,
            &roots[..1],
            |krate, name| !(krate == "atomos-kit" && name == "inner") && name != "THUMBS",
            2,
        )
        .expect("read");
        assert_eq!(kept[0].near.literals, set(&["root-literal"]));
        assert_eq!(kept[0].shared, super::Seen::default());
        assert_eq!(
            kept[2].near.literals,
            set(&["app-{}.service", "de.ts13.atomos.Files", "atomos-files"])
        );
    }

    /// Verifies: REQ-CI-6222. Technique: fault injection (a Rust file of
    /// the crates no parser reads). Oracle: specification -- what cannot be
    /// read is said, never taken for naming nothing.
    #[test]
    fn a_file_the_reading_cannot_parse_is_said() {
        let mut files = MACHINE.to_vec();
        files.push(("crates/atomos-kit/src/broken.rs", "fn f( {\n"));
        let tree = tree(&files);
        let refused = super::reach(&tree, &["crates/atomos-a/tests/machine.rs"], |_, _| true, 1)
            .expect_err("refused");
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].path, "crates/atomos-kit/src/broken.rs");
        assert_eq!(refused[0].rule, super::READING);
    }
}
