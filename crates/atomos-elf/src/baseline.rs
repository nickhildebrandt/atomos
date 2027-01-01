// SPDX-License-Identifier: Apache-2.0

//! The oldest glibc the `atomos` command line runs on, and a program with
//! the libraries it carries held to it (roadmap M2.31).
//!
//! The owner's floor (D-20261223-2358): `atomos` is linked dynamically
//! against glibc, and runs on the oldest glibc among the newest releases of
//! the systems it supports -- today openSUSE Leap 16.1's 2.40
//! (D-20261224-0110). Every other library it needs it carries beside itself
//! (D-20261225-0919), so on a person's computer the one thing that is not
//! atomos's is glibc. Here that glibc is called the **baseline**, as
//! libstdc++ calls the interface it promises its oldest users
//! (`baseline_symbols.txt`); "floor" already names the TPM's minimum
//! version in this crate (`atomos_image::floor`).
//!
//! ## What a symbol version promises
//!
//! A program names each glibc function it takes with the version it was
//! linked against (`pthread_create@GLIBC_2.34`). On another computer the
//! loader binds it to that computer's glibc, which defines every version of
//! every symbol any release before it defined: the processor's fastest
//! variants and the computer's security fixes are that glibc's. What a
//! program cannot do is take a symbol at a version newer than the host's
//! glibc -- the loader refuses it, "version `GLIBC_2.41` not found". So a
//! program runs on every glibc from the baseline on if every symbol it
//! takes is one the baseline's glibc defines at that version. glibc's own
//! lists say exactly that, a release's `*.abilist` files, which its
//! `check-abi` holds every build of the release to; the baseline's are in
//! this crate's `data/glibc-2.40/`, as glibc published them.
//!
//! ## What is held, for each object of the tree
//!
//! The program and every library it carries ([`Baseline::hold`]):
//!
//! 1. The interpreter a program names is x86-64's
//!    (`/lib64/ld-linux-x86-64.so.2`, the psABI's), which every system has.
//! 2. It says where to look for libraries, if anywhere, by `DT_RPATH`, never
//!    by `DT_RUNPATH`. The program finds what the tree carries by its
//!    `DT_RPATH` (`$ORIGIN/../lib`), which the loader searches for every
//!    object it loads, before `LD_LIBRARY_PATH` -- but not for an object
//!    that has a `DT_RUNPATH` of its own (glibc's `_dl_map_object`), and
//!    not at all for a program that has one. A carried `libssl.so.3` with a
//!    `DT_RUNPATH` would take its `libcrypto.so.3` from the host or from
//!    `LD_LIBRARY_PATH`, and the program would run another's code.
//! 3. Each library it needs (`DT_NEEDED`, and each `DT_VERNEED` names) is
//!    either one of glibc's the baseline lists or one the tree carries, by
//!    its `DT_SONAME`; the tree carries each name once.
//! 4. Each version it requires (`DT_VERNEED`) is one the library defines,
//!    as glibc's loader checks it at the start (`_dl_check_map_versions`):
//!    for glibc's, a version of the baseline's list, or one glibc's
//!    `Versions` files define without a symbol ([`UNLISTED`]); for a
//!    carried one, its own `DT_VERDEF`. A version required weakly may be
//!    missing: the loader loads the object without it. `GLIBC_PRIVATE` is
//!    refused whatever: it is glibc's inside, which differs from one build
//!    of glibc to the next.
//! 5. Each symbol it takes at a version, and each it copies out of a
//!    library at one (a copy relocation, which the loader resolves at the
//!    start), is one an object of the loader's scope defines at that
//!    version: a library of glibc's the tree needs, glibc's C library and
//!    loader, or a library the tree carries. The loader binds a versioned
//!    symbol by its version's name in the whole scope, not in the library
//!    the version is required of (`check_match`): `pthread_create` of a
//!    library built before glibc 2.34, required of `libpthread.so.0`, is
//!    the C library's since. A symbol taken weakly is held the same way:
//!    one the baseline lacks would be null on an older glibc, and a call
//!    to it the end of the program. This is stricter than glibc: a weak
//!    reference a program looks for before it calls it would run on an
//!    older glibc too. The check cannot see whether a program looks, so it
//!    admits none above the baseline; one that is needed is a change of
//!    this check, reviewed on its own (roadmap M2.31). Rust's standard
//!    library takes `pidfd_spawnp` and `pidfd_getpid` weakly and looks for
//!    them before it calls them; they are `GLIBC_2.39`'s, which the
//!    baseline has.
//! 6. A symbol it takes without a version, unless weakly, is one some
//!    object of the tree defines, or a library of glibc's in the loader's
//!    scope, as 5 says it.
//!
//! What it answers is the newest glibc version any object requires or
//! takes a symbol at, weakly or not: every host from it on has every
//! symbol of glibc's the tree names. What it refuses is each departure,
//! naming the object, the library and the symbol -- a version a library
//! lacks once, not again for each symbol taken at it. That the program's
//! `DT_RPATH` names the directory the tree carries its libraries in is the
//! start test's (the program started in the systems' own roots), not
//! this: here a carried library is known by the name it gives itself.

use std::collections::{BTreeMap, BTreeSet};

use super::{Binding, Error, Object, Symbol, Symbols};

/// The release of glibc the baseline is.
pub const RELEASE: &str = "2.40";

/// The interpreter every program names: x86-64's, as its psABI fixes it.
pub const INTERPRETER: &str = "/lib64/ld-linux-x86-64.so.2";

/// glibc's C library, in every process's scope.
const C_LIBRARY: &str = "libc.so.6";

/// glibc's inside: the version of what its own libraries share, which no
/// release promises to keep.
const PRIVATE: &str = "GLIBC_PRIVATE";

/// Each library of glibc's the baseline holds, by its soname, with the
/// file of the release's list of what it defines, and the list
/// (`data/glibc-2.40/SOURCE` says where each comes from).
const LISTS: [(&str, &str, &str); 10] = [
    (
        INTERPRETER_NAME,
        "ld.abilist",
        include_str!("../data/glibc-2.40/ld.abilist"),
    ),
    (
        C_LIBRARY,
        "libc.abilist",
        include_str!("../data/glibc-2.40/libc.abilist"),
    ),
    (
        "libm.so.6",
        "libm.abilist",
        include_str!("../data/glibc-2.40/libm.abilist"),
    ),
    (
        "libmvec.so.1",
        "libmvec.abilist",
        include_str!("../data/glibc-2.40/libmvec.abilist"),
    ),
    (
        "libpthread.so.0",
        "libpthread.abilist",
        include_str!("../data/glibc-2.40/libpthread.abilist"),
    ),
    (
        "libdl.so.2",
        "libdl.abilist",
        include_str!("../data/glibc-2.40/libdl.abilist"),
    ),
    (
        "librt.so.1",
        "librt.abilist",
        include_str!("../data/glibc-2.40/librt.abilist"),
    ),
    (
        "libresolv.so.2",
        "libresolv.abilist",
        include_str!("../data/glibc-2.40/libresolv.abilist"),
    ),
    (
        "libutil.so.1",
        "libutil.abilist",
        include_str!("../data/glibc-2.40/libutil.abilist"),
    ),
    (
        "libanl.so.1",
        "libanl.abilist",
        include_str!("../data/glibc-2.40/libanl.abilist"),
    ),
];

/// The loader's own name, by which a library requires its versions.
const INTERPRETER_NAME: &str = "ld-linux-x86-64.so.2";

/// The versions glibc 2.40 defines without a symbol, so that no list names
/// them, each by its library: from the release's `Versions` files, where
/// `elf/Versions` defines `GLIBC_ABI_DT_RELR` (glibc 2.36), which a library
/// linked with `-z pack-relative-relocs` requires. The release's other
/// symbol-less version is `GLIBC_PRIVATE`, which the check refuses.
pub const UNLISTED: [(&str, &str); 1] = [(C_LIBRARY, "GLIBC_ABI_DT_RELR")];

/// What one of glibc's libraries defines at the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Library {
    /// Each version it defines.
    versions: BTreeSet<String>,
    /// Each symbol it defines, by its version.
    symbols: BTreeSet<(String, String)>,
}

/// The baseline: what each library of glibc's defines at [`RELEASE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    /// Each library, by its soname.
    libraries: BTreeMap<String, Library>,
}

atomos_error::error! {
    /// A line of one of glibc's lists that is none of its forms.
    #[error(
        "data/glibc-2.40/{file}:{line}: the line is not `VERSION SYMBOL F` or `VERSION SYMBOL D SIZE`"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unlike {
        /// The list's file.
        pub file: String,
        /// The line, from 1.
        pub line: usize,
    }
}

atomos_error::error! {
    /// A way an object of the tree departs from the baseline: each a sentence
    /// that names the object.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Departure {
        /// It is no object the reader reads.
        #[error("{path} is no object the loader reads")]
        Unreadable {
            /// The object.
            path: String,
            /// Why not.
            #[source]
            why: Error,
        },
        /// The tree carries two libraries of one name.
        #[error("{path} and {other} both call themselves {library}: the tree carries a name once")]
        Twice {
            /// The library found second.
            path: String,
            /// The one found first.
            other: String,
            /// The name.
            library: String,
        },
        /// A program names another interpreter than x86-64's.
        #[error("{path} names the interpreter {interpreter}, not {INTERPRETER}")]
        Interpreter {
            /// The program.
            path: String,
            /// The interpreter it names.
            interpreter: String,
        },
        /// It says where to look for libraries by `DT_RUNPATH`.
        #[error(
            "{path} says where to look for libraries by DT_RUNPATH ({runpath}), beside which the \
             loader passes over the program's DT_RPATH: a library of the host's would be taken for one \
             the tree carries"
        )]
        Runpath {
            /// The object.
            path: String,
            /// Its directories, as written, joined by `:`.
            runpath: String,
        },
        /// It needs a library that is neither glibc's nor carried.
        #[error("{path} needs {library}, which is neither glibc's nor carried beside it")]
        Library {
            /// The object.
            path: String,
            /// The library.
            library: String,
        },
        /// It requires glibc's inside.
        #[error(
            "{path} requires {PRIVATE} of {library}, glibc's inside, which differs from one build of \
             glibc to the next"
        )]
        Private {
            /// The object.
            path: String,
            /// The library.
            library: String,
        },
        /// It requires a version the library does not define.
        #[error("{path} requires {version} of {library}, which {library} does not define{}", at_baseline(*library_is_glibc))]
        Version {
            /// The object.
            path: String,
            /// The library.
            library: String,
            /// The version.
            version: String,
            /// Whether the library is glibc's, whose baseline is meant.
            library_is_glibc: bool,
        },
        /// It takes a symbol at a version nothing in the loader's scope defines
        /// it at.
        #[error("{path} takes {symbol}@{version}, required of {library}, which no library it loads defines{}", at_baseline(*library_is_glibc))]
        Symbol {
            /// The object.
            path: String,
            /// The library the version is required of.
            library: String,
            /// The symbol.
            symbol: String,
            /// The version.
            version: String,
            /// Whether the library is glibc's, whose baseline is meant.
            library_is_glibc: bool,
        },
        /// It takes a symbol without a version that nothing defines.
        #[error(
            "{path} takes {symbol}, which no object of the tree and no library of glibc's it loads \
             defines"
        )]
        Unversioned {
            /// The object.
            path: String,
            /// The symbol.
            symbol: String,
        },
    }
}

/// Where a departure is from glibc: the release it is held to.
fn at_baseline(library_is_glibc: bool) -> String {
    if library_is_glibc {
        format!(" in glibc {RELEASE}")
    } else {
        String::new()
    }
}

impl Baseline {
    /// glibc at [`RELEASE`], as its lists in `data/glibc-2.40/` say it.
    ///
    /// # Errors
    ///
    /// [`Unlike`] for a line of a list that is none of its forms.
    pub fn glibc() -> Result<Self, Unlike> {
        let mut baseline = Self::read(&LISTS)?;
        for (library, version) in UNLISTED {
            let library = baseline.libraries.entry(library.to_owned()).or_default();
            library.versions.insert(version.to_owned());
        }
        Ok(baseline)
    }

    /// The baseline `lists` say: each library's soname, its list's file,
    /// and the list in glibc's `abilist` form, one symbol a line: its
    /// version, its name, `F` for a function or `D` and its size for data.
    fn read(lists: &[(&str, &str, &str)]) -> Result<Self, Unlike> {
        let mut libraries = BTreeMap::new();
        for (soname, file, list) in lists {
            let mut library = Library::default();
            for (number, line) in list.lines().enumerate() {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let ([version, symbol, "F"] | [version, symbol, "D", _]) = fields.as_slice() else {
                    return Err(Unlike {
                        file: (*file).to_owned(),
                        line: number + 1,
                    });
                };
                library.versions.insert((*version).to_owned());
                library
                    .symbols
                    .insert(((*version).to_owned(), (*symbol).to_owned()));
            }
            libraries.insert((*soname).to_owned(), library);
        }
        Ok(Self { libraries })
    }

    /// `objects` -- the program and each library it carries, each by its
    /// path and its bytes -- held to the baseline, as the module says.
    ///
    /// The newest version of glibc's any object requires or takes a symbol
    /// at, weakly or not, by its name -- every host from it on has every
    /// symbol of glibc's the tree names --, or none where nothing is
    /// required of glibc.
    ///
    /// # Errors
    ///
    /// Every [`Departure`]: first each object that cannot be read and each
    /// name carried twice, then each object's in the order of the objects
    /// and, within one, of its tables.
    pub fn hold(&self, objects: &[(&str, &[u8])]) -> Result<Option<String>, Vec<Departure>> {
        let mut departures = Vec::new();
        let mut read = Vec::new();
        for (path, bytes) in objects {
            let both = || -> Result<_, Error> { Ok((super::read(bytes)?, super::symbols(bytes)?)) };
            match both() {
                Ok((object, symbols)) => read.push(Read {
                    path,
                    object,
                    symbols,
                }),
                Err(why) => departures.push(Departure::Unreadable {
                    path: (*path).to_owned(),
                    why,
                }),
            }
        }
        let tree = Tree::of(&read, &mut departures);
        let scope = self.scope(&read);
        let mut newest = None;
        for one in &read {
            self.hold_one(one, &tree, &scope, &mut newest, &mut departures);
        }
        if departures.is_empty() {
            Ok(newest)
        } else {
            Err(departures)
        }
    }

    /// The libraries of glibc's in the loader's scope: each the tree needs,
    /// and the C library and the loader, which every process has.
    fn scope(&self, read: &[Read<'_>]) -> Vec<&Library> {
        let needed: BTreeSet<&str> = read
            .iter()
            .flat_map(|one| one.object.needed.iter().map(String::as_str))
            .chain([C_LIBRARY, INTERPRETER_NAME])
            .collect();
        self.libraries
            .iter()
            .filter(|(soname, _)| needed.contains(soname.as_str()))
            .map(|(_, library)| library)
            .collect()
    }

    /// One object of the tree held to the baseline: the newest version of
    /// glibc's it requires kept in `newest`, each departure added to
    /// `departures`.
    fn hold_one(
        &self,
        one: &Read<'_>,
        tree: &Tree<'_>,
        scope: &[&Library],
        newest: &mut Option<String>,
        departures: &mut Vec<Departure>,
    ) {
        let path = one.path.to_owned();
        if let Some(interpreter) = &one.object.interpreter
            && interpreter != INTERPRETER
        {
            departures.push(Departure::Interpreter {
                path: path.clone(),
                interpreter: interpreter.clone(),
            });
        }
        if let Some(runpath) = &one.object.runpath {
            departures.push(Departure::Runpath {
                path: path.clone(),
                runpath: runpath.join(":"),
            });
        }
        let known = |library: &str| {
            self.libraries.contains_key(library) || tree.carried.contains_key(library)
        };
        let mut unknown: Vec<&str> = Vec::new();
        let named = one.object.needed.iter().map(String::as_str).chain(
            one.symbols
                .requirements
                .iter()
                .map(|requirement| requirement.library.as_str()),
        );
        for library in named {
            if !known(library) && !unknown.contains(&library) {
                unknown.push(library);
                departures.push(Departure::Library {
                    path: path.clone(),
                    library: library.to_owned(),
                });
            }
        }
        for requirement in &one.symbols.requirements {
            let library = requirement.library.as_str();
            let glibc = self.libraries.get(library);
            for version in &requirement.versions {
                let defined = match (glibc, tree.carried.get(library)) {
                    (Some(_), _) if version.name == PRIVATE => {
                        departures.push(Departure::Private {
                            path: path.clone(),
                            library: library.to_owned(),
                        });
                        continue;
                    }
                    (Some(glibc), _) => glibc.versions.contains(&version.name),
                    (None, Some(carried)) => carried.versions.contains(version.name.as_str()),
                    // Neither glibc's nor carried: said above.
                    (None, None) => continue,
                };
                if defined && glibc.is_some() && release(&version.name).is_some() {
                    *newest = Some(newer(newest.take(), &version.name));
                } else if !defined && !version.weak {
                    departures.push(Departure::Version {
                        path: path.clone(),
                        library: library.to_owned(),
                        version: version.name.clone(),
                        library_is_glibc: glibc.is_some(),
                    });
                }
            }
        }
        // What it takes, and what it copies out of a library at a version
        // it requires of it.
        let copied = one
            .symbols
            .defined
            .iter()
            .filter(|symbol| symbol.library.is_some());
        for symbol in one.symbols.undefined.iter().chain(copied) {
            if let Some(departure) = self.taken(&path, symbol, tree, scope) {
                departures.push(departure);
            }
        }
    }

    /// The departure of `symbol`, which the object at `path` takes, if it
    /// is one. A symbol at a version its library lacks, required other than
    /// weakly, is none: the version is the departure, said once.
    fn taken(
        &self,
        path: &str,
        symbol: &Symbol,
        tree: &Tree<'_>,
        scope: &[&Library],
    ) -> Option<Departure> {
        let (Some(version), Some(library)) = (&symbol.version, &symbol.library) else {
            let defined = tree.names.contains(symbol.name.as_str())
                || scope
                    .iter()
                    .any(|library| library.symbols.iter().any(|(_, name)| *name == symbol.name));
            let weakly = symbol.binding == Binding::Weak;
            return (!weakly && !defined).then(|| Departure::Unversioned {
                path: path.to_owned(),
                symbol: symbol.name.clone(),
            });
        };
        let (versions, glibc) = match (
            self.libraries.get(library),
            tree.carried.get(library.as_str()),
        ) {
            (Some(glibc), _) => (glibc.versions.contains(&version.name), true),
            (None, Some(carried)) => (carried.versions.contains(version.name.as_str()), false),
            // Neither glibc's nor carried: said where it is named.
            (None, None) => return None,
        };
        let wanted = (version.name.clone(), symbol.name.clone());
        let defined = scope
            .iter()
            .any(|library| library.symbols.contains(&wanted))
            || tree.carried.values().any(|carried| {
                carried
                    .symbols
                    .contains(&(version.name.as_str(), symbol.name.as_str()))
            });
        (!defined && (versions || version.weak) && version.name != PRIVATE).then(|| {
            Departure::Symbol {
                path: path.to_owned(),
                library: library.clone(),
                symbol: symbol.name.clone(),
                version: version.name.clone(),
                library_is_glibc: glibc,
            }
        })
    }
}

/// An object of the tree, read.
struct Read<'a> {
    /// Where it is.
    path: &'a str,
    /// What it asks of the loader.
    object: Object,
    /// Its symbols and versions.
    symbols: Symbols,
}

/// A library the tree carries: what it defines.
struct Carried<'a> {
    /// Where it is.
    path: &'a str,
    /// Each version it defines.
    versions: BTreeSet<&'a str>,
    /// Each symbol it defines at a version of its own, by the version.
    symbols: BTreeSet<(&'a str, &'a str)>,
}

/// What the tree itself defines.
struct Tree<'a> {
    /// Each library it carries, by the name it gives itself.
    carried: BTreeMap<&'a str, Carried<'a>>,
    /// Every symbol any of its objects defines, for one taken without a
    /// version: none it copies out of a library.
    names: BTreeSet<&'a str>,
}

impl<'a> Tree<'a> {
    /// What the objects `read` define; a name carried twice added to
    /// `departures`, the first kept.
    fn of(read: &'a [Read<'a>], departures: &mut Vec<Departure>) -> Self {
        let mut carried: BTreeMap<&str, Carried<'_>> = BTreeMap::new();
        let mut names = BTreeSet::new();
        for one in read {
            let own = || {
                one.symbols
                    .defined
                    .iter()
                    .filter(|symbol| symbol.library.is_none())
            };
            names.extend(own().map(|symbol| symbol.name.as_str()));
            let Some(soname) = &one.object.soname else {
                continue;
            };
            if let Some(first) = carried.get(soname.as_str()) {
                departures.push(Departure::Twice {
                    path: one.path.to_owned(),
                    other: first.path.to_owned(),
                    library: soname.clone(),
                });
                continue;
            }
            let versions = one
                .symbols
                .definitions
                .iter()
                .filter(|definition| !definition.base)
                .map(|definition| definition.name.as_str())
                .collect();
            let symbols = own()
                .filter_map(|symbol| {
                    let version = symbol.version.as_ref()?;
                    Some((version.name.as_str(), symbol.name.as_str()))
                })
                .collect();
            carried.insert(
                soname.as_str(),
                Carried {
                    path: one.path,
                    versions,
                    symbols,
                },
            );
        }
        Self { carried, names }
    }
}

/// The newer of `held` and `version`, glibc's versions ordered by the
/// releases they name (`GLIBC_2.2.5` before `GLIBC_2.34`).
fn newer(held: Option<String>, version: &str) -> String {
    match held {
        Some(held) if release(&held) >= release(version) => held,
        _ => version.to_owned(),
    }
}

/// The release a version of glibc's names, by its numbers: `GLIBC_2.2.5` is
/// 2, 2, 5. None for one that names none, `GLIBC_ABI_DT_RELR`.
fn release(version: &str) -> Option<Vec<u32>> {
    version
        .strip_prefix("GLIBC_")?
        .split('.')
        .map(|part| part.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_testkit::elf::{Builder, Taken, interface};

    use super::{
        Baseline, Departure, INTERPRETER, LISTS, RELEASE, UNLISTED, Unlike, newer, release,
    };
    use crate::Error;

    /// The list glibc published beside each library, as `SOURCE` names it.
    const SOURCE: &str = include_str!("../data/glibc-2.40/SOURCE");

    /// `symbol` taken of `library` at `version`, bound as `weak` says.
    fn taken<'a>(symbol: &'a str, library: &'a str, version: &'a str, weak: bool) -> Taken<'a> {
        Taken {
            symbol,
            library,
            version: Some(version),
            weak,
            copied: false,
        }
    }

    /// `symbol` taken without a version, bound as `weak` says.
    fn unversioned(symbol: &str, weak: bool) -> Taken<'_> {
        Taken {
            symbol,
            library: "",
            version: None,
            weak,
            copied: false,
        }
    }

    /// A program that needs `needed`, takes `takes`, and names x86-64's
    /// interpreter.
    fn program(needed: &[&str], takes: &[Taken<'_>]) -> Vec<u8> {
        interface(None, Some(INTERPRETER), needed, &[], takes).bytes()
    }

    /// A tree as `atomos`'s archive lays it: the program, built as Rust and
    /// glibc 2.41 build it, and the libraries it carries -- libssl taking
    /// libcrypto's versions and glibc's, libcrypto glibc's and defining
    /// two symbols at one version, as a library defines most of its own;
    /// each object a builder still, for a test to add to.
    fn laid() -> Vec<(&'static str, Builder)> {
        let program = interface(
            None,
            Some(INTERPRETER),
            &["libssl.so.3", "libcrypto.so.3", "libc.so.6", "libm.so.6"],
            &[],
            &[
                taken("__libc_start_main", "libc.so.6", "GLIBC_2.34", false),
                taken("pthread_create", "libc.so.6", "GLIBC_2.34", false),
                taken("memcpy", "libc.so.6", "GLIBC_2.14", false),
                taken("fstat", "libc.so.6", "GLIBC_2.33", false),
                taken("exp", "libm.so.6", "GLIBC_2.29", false),
                taken("pidfd_spawnp", "libc.so.6", "GLIBC_2.39", true),
                taken("pidfd_getpid", "libc.so.6", "GLIBC_2.39", true),
                taken("SSL_new", "libssl.so.3", "OPENSSL_3.0.0", false),
                taken("EVP_MD_fetch", "libcrypto.so.3", "OPENSSL_3.0.0", false),
                taken("EVP_CIPHER_fetch", "libcrypto.so.3", "OPENSSL_3.0.0", false),
                unversioned("__gmon_start__", true),
            ],
        );
        let ssl = interface(
            Some("libssl.so.3"),
            None,
            &["libcrypto.so.3", "libc.so.6"],
            &[("SSL_new", "OPENSSL_3.0.0")],
            &[
                taken("EVP_MD_fetch", "libcrypto.so.3", "OPENSSL_3.0.0", false),
                taken("malloc", "libc.so.6", "GLIBC_2.2.5", false),
            ],
        );
        let crypto = interface(
            Some("libcrypto.so.3"),
            None,
            &["libc.so.6"],
            &[
                ("EVP_MD_fetch", "OPENSSL_3.0.0"),
                ("EVP_CIPHER_fetch", "OPENSSL_3.0.0"),
            ],
            &[taken("getrandom", "libc.so.6", "GLIBC_2.25", false)],
        );
        vec![
            ("bin/atomos", program),
            ("lib/libssl.so.3", ssl),
            ("lib/libcrypto.so.3", crypto),
        ]
    }

    /// The tree [`laid`] lays, in bytes.
    fn archive() -> Vec<(&'static str, Vec<u8>)> {
        laid()
            .into_iter()
            .map(|(path, object)| (path, object.bytes()))
            .collect()
    }

    /// `tree` held to glibc's baseline.
    fn held(tree: &[(&str, Vec<u8>)]) -> Result<Option<String>, Vec<Departure>> {
        let objects: Vec<(&str, &[u8])> = tree
            .iter()
            .map(|(path, bytes)| (*path, bytes.as_slice()))
            .collect();
        Baseline::glibc()
            .expect("glibc's lists read")
            .hold(&objects)
    }

    /// The departure of `symbol` at `version`, required of `library` by the
    /// program.
    fn symbol(library: &str, symbol: &str, version: &str, glibc: bool) -> Departure {
        Departure::Symbol {
            path: "bin/atomos".to_owned(),
            library: library.to_owned(),
            symbol: symbol.to_owned(),
            version: version.to_owned(),
            library_is_glibc: glibc,
        }
    }

    /// Verifies: REQ-IMAGE-340. Technique: exhaustive -- every list, every
    /// byte, held to the source. Oracle: glibc 2.40's signed release -- every
    /// list is the one `SOURCE` names by its SHA-256, taken from the
    /// tarball whose SHA-256 and signature it records; and glibc 2.40's
    /// NEWS: libc's newest version is `GLIBC_2.39` (2.40 added no function
    /// to libc), libm's `GLIBC_2.40` (2.40's new math functions); and its
    /// `elf/Versions`, which defines `GLIBC_ABI_DT_RELR` without a symbol.
    #[test]
    fn the_baseline_is_glibc_2_40_s_own_lists_byte_for_byte() {
        let rows: Vec<Vec<&str>> = SOURCE
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|fields| fields.len() == 4 && fields[0].ends_with(".abilist"))
            .collect();
        assert_eq!(rows.len(), LISTS.len(), "SOURCE names each list once");
        for row in &rows {
            let (file, soname, digest) = (row[0], row[1], row[3]);
            let lists: Vec<&str> = LISTS
                .iter()
                .filter(|(each, named, _)| *each == soname && *named == file)
                .map(|(_, _, list)| *list)
                .collect();
            assert_eq!(lists.len(), 1, "{file} is the list of {soname}");
            let actual = atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                lists.concat().as_bytes(),
            ));
            assert_eq!(actual, digest, "{file} is the release's own");
        }
        let baseline = Baseline::glibc().expect("every list reads");
        let newest = |soname: &str| {
            baseline.libraries[soname]
                .versions
                .iter()
                .filter(|version| release(version).is_some())
                .cloned()
                .reduce(|held, version| newer(Some(held), &version))
        };
        assert_eq!(newest("libc.so.6").as_deref(), Some("GLIBC_2.39"));
        assert_eq!(newest("libm.so.6").as_deref(), Some("GLIBC_2.40"));
        assert!(
            baseline.libraries["libc.so.6"]
                .versions
                .contains("GLIBC_ABI_DT_RELR")
        );
        assert_eq!(UNLISTED, [("libc.so.6", "GLIBC_ABI_DT_RELR")]);
        assert_eq!(RELEASE, "2.40");
    }

    /// Verifies: REQ-IMAGE-340. Technique: scenario. Oracle: the floor
    /// (D-20261223-2358) and the exitquestions study's measurement of
    /// `atomos` (its section 1.1): a program built as Rust builds it, with
    /// the libraries it carries, requires `GLIBC_2.34`, and takes
    /// `pidfd_spawnp` and `pidfd_getpid` weakly at `GLIBC_2.39`, which glibc
    /// 2.40 defines: every host from 2.39 on has every symbol it names.
    #[test]
    fn a_program_with_the_libraries_it_carries_meets_the_baseline() {
        assert_eq!(held(&archive()), Ok(Some("GLIBC_2.39".to_owned())));
    }

    /// Verifies: REQ-IMAGE-340. Technique: scenario -- a library built
    /// before glibc 2.34 merged libpthread into libc, taking
    /// `pthread_create` and `dlopen` of the libraries they were in then; a
    /// library linked with packed relative relocations; the newest version
    /// required by a carried library rather than the program. Oracle:
    /// glibc's loader, which binds a versioned symbol by its version's name
    /// in the whole scope (`check_match`), and glibc 2.40's `elf/Versions`.
    #[test]
    fn a_symbol_is_found_wherever_the_loader_finds_it() {
        let mut tree = archive();
        tree[0].1 = program(
            &["libold.so.1", "libc.so.6"],
            &[taken("__libc_start_main", "libc.so.6", "GLIBC_2.34", false)],
        );
        tree.push((
            "lib/libold.so.1",
            interface(
                Some("libold.so.1"),
                None,
                &["libpthread.so.0", "libdl.so.2", "libc.so.6"],
                &[],
                &[
                    taken("pthread_create", "libpthread.so.0", "GLIBC_2.2.5", false),
                    taken("dlopen", "libdl.so.2", "GLIBC_2.2.5", false),
                    taken("__isoc23_strtol", "libc.so.6", "GLIBC_2.38", false),
                    taken("", "libc.so.6", "GLIBC_ABI_DT_RELR", false),
                ],
            )
            .bytes(),
        ));
        assert_eq!(held(&tree), Ok(Some("GLIBC_2.38".to_owned())));
    }

    /// Verifies: REQ-IMAGE-340. Technique: fault-injection -- the breaker: a
    /// symbol planted at a version newer than the baseline, and one at a
    /// version the baseline has but not for that symbol. Oracle: glibc's
    /// loader, "version `GLIBC_2.41` not found", and its lists.
    #[test]
    fn a_symbol_planted_above_the_baseline_is_refused_naming_it() {
        let mut tree = archive();
        tree[0].1 = program(
            &["libc.so.6"],
            &[
                taken("__libc_start_main", "libc.so.6", "GLIBC_2.34", false),
                taken("pthread_create", "libc.so.6", "GLIBC_2.41", false),
                taken("pthread_join", "libc.so.6", "GLIBC_2.41", false),
                taken("arc4random", "libc.so.6", "GLIBC_2.34", false),
            ],
        );
        let refused = held(&tree).expect_err("refused");
        assert_eq!(
            refused,
            [
                Departure::Version {
                    path: "bin/atomos".to_owned(),
                    library: "libc.so.6".to_owned(),
                    version: "GLIBC_2.41".to_owned(),
                    library_is_glibc: true,
                },
                symbol("libc.so.6", "arc4random", "GLIBC_2.34", true),
            ]
        );
        assert_eq!(
            refused[0].to_string(),
            "bin/atomos requires GLIBC_2.41 of libc.so.6, which libc.so.6 does not define in \
             glibc 2.40"
        );
        assert_eq!(
            refused[1].to_string(),
            "bin/atomos takes arc4random@GLIBC_2.34, required of libc.so.6, which no library it \
             loads defines in glibc 2.40"
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: fault-injection -- a data object
    /// copied out of glibc at a version that has it not, and at one that
    /// has it. Oracle: glibc's loader, which resolves a copy relocation at
    /// the start: "symbol `environ` version `GLIBC_2.34` not defined in
    /// file `libc.so.6` with link time reference".
    #[test]
    fn a_symbol_copied_out_of_glibc_is_held_as_one_taken() {
        let copied = |version| {
            let mut environ = taken("environ", "libc.so.6", version, false);
            environ.copied = true;
            [(
                "bin/atomos",
                program(
                    &["libc.so.6"],
                    &[
                        taken("__libc_start_main", "libc.so.6", "GLIBC_2.34", false),
                        environ,
                    ],
                ),
            )]
        };
        assert_eq!(
            held(&copied("GLIBC_2.2.5")),
            Ok(Some("GLIBC_2.34".to_owned()))
        );
        assert_eq!(
            held(&copied("GLIBC_2.34")),
            Err(vec![symbol("libc.so.6", "environ", "GLIBC_2.34", true)])
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- a weak reference
    /// above the baseline, alone at its version and beside a strong one;
    /// a weak one at a version the baseline has but not for that symbol.
    /// Oracle: the gABI (a weak reference nothing defines is null, and a
    /// call to it ends the program) and glibc's loader (a version required
    /// weakly that it lacks loads; one required strongly does not).
    #[test]
    fn a_weak_reference_the_baseline_lacks_is_refused_as_a_strong_one() {
        let weak = [(
            "bin/atomos",
            program(
                &["libc.so.6"],
                &[
                    taken("pidfd_spawnp", "libc.so.6", "GLIBC_2.39", true),
                    taken("pidfd_info", "libc.so.6", "GLIBC_2.39", true),
                    taken(
                        "posix_spawn_file_actions_addchdir",
                        "libc.so.6",
                        "GLIBC_2.41",
                        true,
                    ),
                ],
            ),
        )];
        assert_eq!(
            held(&weak),
            Err(vec![
                symbol("libc.so.6", "pidfd_info", "GLIBC_2.39", true),
                symbol(
                    "libc.so.6",
                    "posix_spawn_file_actions_addchdir",
                    "GLIBC_2.41",
                    true
                ),
            ])
        );
        // Beside a strong one, the version is required strongly: it is the
        // departure, once.
        let strong = [(
            "bin/atomos",
            program(
                &["libc.so.6"],
                &[
                    taken(
                        "posix_spawn_file_actions_addchdir",
                        "libc.so.6",
                        "GLIBC_2.41",
                        true,
                    ),
                    taken("pthread_create", "libc.so.6", "GLIBC_2.41", false),
                ],
            ),
        )];
        assert_eq!(
            held(&strong),
            Err(vec![Departure::Version {
                path: "bin/atomos".to_owned(),
                library: "libc.so.6".to_owned(),
                version: "GLIBC_2.41".to_owned(),
                library_is_glibc: true,
            }])
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- a library neither
    /// glibc's nor carried, needed and taken from, and one only a version
    /// requirement names; a version and a symbol a carried library does
    /// not define; a symbol without a version nothing defines; glibc's
    /// inside; another interpreter; two libraries of one name; bytes that
    /// are no object. Oracle: the owner's J2 (every library but glibc
    /// carried, D-20261225-0919), the LSB's symbol versioning, and glibc's
    /// `GLIBC_PRIVATE`, which no release keeps.
    #[test]
    fn what_the_tree_does_not_carry_and_glibc_does_not_define_is_refused() {
        let mut tree = archive();
        tree[0].1 = interface(
            None,
            Some("/lib/ld-musl-x86_64.so.1"),
            &["libssl.so.3", "libjemalloc.so.2"],
            &[],
            &[
                taken("SSL_new", "libssl.so.3", "OPENSSL_3.5.0", false),
                taken("SSL_free", "libssl.so.3", "OPENSSL_3.0.0", false),
                taken("mallocx", "libjemalloc.so.2", "JEMALLOC_5", false),
                taken("inflate", "libz.so.1", "ZLIB_1.2.9", false),
                taken("__libc_enable_secure", "libc.so.6", "GLIBC_PRIVATE", false),
                unversioned("je_malloc", false),
                unversioned("SSL_new", false),
                unversioned("strlen", false),
            ],
        )
        .bytes();
        tree.push(("lib/notes.txt", b"not an object".to_vec()));
        tree.push((
            "lib/libssl.so.3.5",
            interface(Some("libssl.so.3"), None, &[], &[], &[]).bytes(),
        ));
        let path = "bin/atomos".to_owned();
        let refused = held(&tree).expect_err("refused");
        assert_eq!(
            refused,
            [
                Departure::Unreadable {
                    path: "lib/notes.txt".to_owned(),
                    why: Error::NotElf,
                },
                Departure::Twice {
                    path: "lib/libssl.so.3.5".to_owned(),
                    other: "lib/libssl.so.3".to_owned(),
                    library: "libssl.so.3".to_owned(),
                },
                Departure::Interpreter {
                    path: path.clone(),
                    interpreter: "/lib/ld-musl-x86_64.so.1".to_owned(),
                },
                Departure::Library {
                    path: path.clone(),
                    library: "libjemalloc.so.2".to_owned(),
                },
                Departure::Library {
                    path: path.clone(),
                    library: "libz.so.1".to_owned(),
                },
                Departure::Version {
                    path: path.clone(),
                    library: "libssl.so.3".to_owned(),
                    version: "OPENSSL_3.5.0".to_owned(),
                    library_is_glibc: false,
                },
                Departure::Private {
                    path: path.clone(),
                    library: "libc.so.6".to_owned(),
                },
                symbol("libssl.so.3", "SSL_free", "OPENSSL_3.0.0", false),
                Departure::Unversioned {
                    path,
                    symbol: "je_malloc".to_owned(),
                },
            ]
        );
        let said: Vec<String> = refused.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "lib/notes.txt is no object the loader reads",
                "lib/libssl.so.3.5 and lib/libssl.so.3 both call themselves libssl.so.3: the \
                 tree carries a name once",
                "bin/atomos names the interpreter /lib/ld-musl-x86_64.so.1, not \
                 /lib64/ld-linux-x86-64.so.2",
                "bin/atomos needs libjemalloc.so.2, which is neither glibc's nor carried beside it",
                "bin/atomos needs libz.so.1, which is neither glibc's nor carried beside it",
                "bin/atomos requires OPENSSL_3.5.0 of libssl.so.3, which libssl.so.3 does not \
                 define",
                "bin/atomos requires GLIBC_PRIVATE of libc.so.6, glibc's inside, which differs \
                 from one build of glibc to the next",
                "bin/atomos takes SSL_free@OPENSSL_3.0.0, required of libssl.so.3, which no \
                 library it loads defines",
                "bin/atomos takes je_malloc, which no object of the tree and no library of glibc's \
                 it loads defines",
            ]
        );
    }

    /// `DT_NEEDED`, a library an object needs.
    const NEEDED: u64 = 1;

    /// `DT_RPATH`, where an object says to look for what it and every object
    /// it loads need.
    const RPATH: u64 = 15;

    /// `DT_RUNPATH`, where an object says to look for what it alone needs.
    const RUNPATH: u64 = 29;

    /// The archive's tree with the dynamic section's `entries` -- each a tag
    /// and its text -- added to the object at `path`.
    fn laid_with(path: &str, entries: &[(u64, &str)]) -> Vec<(&'static str, Vec<u8>)> {
        laid()
            .into_iter()
            .map(|(each, mut object)| {
                if each == path {
                    for (tag, text) in entries {
                        object.named(*tag, text);
                    }
                }
                (each, object.bytes())
            })
            .collect()
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- where an object
    /// says to look for libraries: nowhere, by `DT_RPATH` (the program and
    /// a library), by `DT_RUNPATH` (a library, the program, an empty one),
    /// and by both;
    /// fault-injection, the breaker: a `DT_RUNPATH` planted in a carried
    /// library of a tree that is held without it. Oracle: glibc's loader
    /// (`_dl_map_object`), which searches the program's `DT_RPATH` for an
    /// object only where that object has no `DT_RUNPATH`, and reads no
    /// `DT_RPATH` beside one; and the hostintake addendum's B.2 (no file of
    /// `lib/` carries a `DT_RUNPATH`).
    #[test]
    fn an_object_that_says_where_to_look_by_runpath_is_refused() {
        let newest = Ok(Some("GLIBC_2.39".to_owned()));
        assert_eq!(held(&laid_with("bin/atomos", &[])), newest, "nowhere");
        assert_eq!(
            held(&laid_with("bin/atomos", &[(RPATH, "$ORIGIN/../lib")])),
            newest
        );
        assert_eq!(
            held(&laid_with("lib/libssl.so.3", &[(RPATH, "$ORIGIN")])),
            newest
        );
        let runpath = |path: &str, runpath: &str| Departure::Runpath {
            path: path.to_owned(),
            runpath: runpath.to_owned(),
        };
        let planted = laid_with("lib/libssl.so.3", &[(RUNPATH, "$ORIGIN:/opt/ssl/lib")]);
        let refused = held(&planted).expect_err("refused");
        assert_eq!(
            refused,
            [runpath("lib/libssl.so.3", "$ORIGIN:/opt/ssl/lib")]
        );
        let said: Vec<String> = refused.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            [
                "lib/libssl.so.3 says where to look for libraries by DT_RUNPATH \
                 ($ORIGIN:/opt/ssl/lib), beside which the loader passes over the program's \
                 DT_RPATH: a library of the host's would be taken for one the tree carries"
            ]
        );
        assert_eq!(
            held(&laid_with("bin/atomos", &[(RUNPATH, "$ORIGIN/../lib")])),
            Err(vec![runpath("bin/atomos", "$ORIGIN/../lib")])
        );
        assert_eq!(
            held(&laid_with(
                "lib/libssl.so.3",
                &[(RPATH, "$ORIGIN"), (RUNPATH, "$ORIGIN/runpath")]
            )),
            Err(vec![runpath("lib/libssl.so.3", "$ORIGIN/runpath")])
        );
        // An empty one says nowhere, yet the loader, seeing the tag, still
        // passes over the program's `DT_RPATH`.
        assert_eq!(
            held(&laid_with("lib/libssl.so.3", &[(RUNPATH, "")])),
            Err(vec![runpath("lib/libssl.so.3", "")])
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- a symbol taken
    /// without a version by a carried library the program loads, defined by
    /// a library of glibc's nothing loads, by one the library needs itself,
    /// and by one the program needs. Oracle: glibc's loader, which looks a
    /// symbol up in the libraries it has loaded (the global scope,
    /// `_dl_lookup_symbol_x`) and in no other: `_ZGVdN4v_cos` of
    /// `libmvec.so.1`, which nothing loads, is "undefined symbol". (Not one
    /// of `libanl.so.1`'s: glibc 2.34 moved those into the C library, which
    /// every process loads.)
    #[test]
    fn a_symbol_taken_without_a_version_is_found_only_where_the_loader_looks() {
        let tree = |own: &[&str], program: &[(u64, &str)]| {
            let mut needed = vec!["libc.so.6"];
            needed.extend_from_slice(own);
            let resolver = interface(
                Some("libresolver.so.1"),
                None,
                &needed,
                &[],
                &[unversioned("_ZGVdN4v_cos", false)],
            )
            .bytes();
            let mut entries = vec![(NEEDED, "libresolver.so.1")];
            entries.extend_from_slice(program);
            let mut tree = laid_with("bin/atomos", &entries);
            tree.push(("lib/libresolver.so.1", resolver));
            tree
        };
        assert_eq!(
            held(&tree(&[], &[])),
            Err(vec![Departure::Unversioned {
                path: "lib/libresolver.so.1".to_owned(),
                symbol: "_ZGVdN4v_cos".to_owned(),
            }]),
            "libmvec.so.1, which defines it, is loaded by nothing"
        );
        let newest = Ok(Some("GLIBC_2.39".to_owned()));
        assert_eq!(held(&tree(&["libmvec.so.1"], &[])), newest, "its own");
        assert_eq!(
            held(&tree(&[], &[(NEEDED, "libmvec.so.1")])),
            newest,
            "the program's"
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: boundary -- a program that needs
    /// nothing of glibc. Oracle: the floor -- a tree that names nothing of
    /// glibc's runs on every glibc.
    #[test]
    fn a_tree_that_requires_nothing_of_glibc_says_so() {
        let tree = [
            (
                "bin/atomos",
                program(
                    &["libz.so.1"],
                    &[taken("inflate", "libz.so.1", "ZLIB_1.2.9", false)],
                ),
            ),
            (
                "lib/libz.so.1",
                interface(
                    Some("libz.so.1"),
                    None,
                    &[],
                    &[("inflate", "ZLIB_1.2.9")],
                    &[],
                )
                .bytes(),
            ),
        ];
        assert_eq!(held(&tree), Ok(None));
    }

    /// Verifies: REQ-IMAGE-340. Technique: boundary -- a version required
    /// weakly that the carried library lacks, with a symbol taken at it.
    /// Oracle: glibc's loader: the object loads, and the symbol is null.
    #[test]
    fn a_symbol_at_a_weak_version_a_carried_library_lacks_is_refused() {
        let tree = [
            (
                "bin/atomos",
                program(
                    &["libz.so.1"],
                    &[taken("inflate", "libz.so.1", "ZLIB_1.2.9", true)],
                ),
            ),
            (
                "lib/libz.so.1",
                interface(Some("libz.so.1"), None, &[], &[], &[]).bytes(),
            ),
        ];
        assert_eq!(
            held(&tree),
            Err(vec![symbol("libz.so.1", "inflate", "ZLIB_1.2.9", false)])
        );
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- versions of two
    /// releases in either order, and one that names no release. Oracle:
    /// glibc's numbering of its versions, `GLIBC_<release>`.
    #[test]
    fn glibc_s_versions_are_ordered_by_the_releases_they_name() {
        assert_eq!(newer(None, "GLIBC_2.2.5"), "GLIBC_2.2.5");
        assert_eq!(
            newer(Some("GLIBC_2.2.5".to_owned()), "GLIBC_2.34"),
            "GLIBC_2.34"
        );
        assert_eq!(
            newer(Some("GLIBC_2.34".to_owned()), "GLIBC_2.4"),
            "GLIBC_2.34"
        );
        assert_eq!(release("GLIBC_2.2.5"), Some(vec![2, 2, 5]));
        assert_eq!(release("GLIBC_ABI_DT_RELR"), None);
        assert_eq!(release("OPENSSL_3.0.0"), None);
    }

    /// Verifies: REQ-IMAGE-340. Technique: partition -- each form of a line
    /// of glibc's lists, and a line of none. Oracle: glibc's
    /// `scripts/abilist.awk`, which writes `VERSION SYMBOL F` and `VERSION
    /// SYMBOL D SIZE`.
    #[test]
    fn a_line_of_a_list_in_none_of_its_forms_is_refused_at_its_place() {
        let list = |text| [("libx.so.1", "libx.abilist", text)];
        let read = Baseline::read(&list("X_1 f F\nX_1 d D 0x8\n")).expect("read");
        assert_eq!(read.libraries["libx.so.1"].symbols.len(), 2);
        for bad in [
            "X_1 f F\nX_1 g\n",
            "X_1 f F\nX_1 g D\n",
            "X_1 f F\nX_1 g T\n",
        ] {
            assert_eq!(
                Baseline::read(&list(bad)),
                Err(Unlike {
                    file: "libx.abilist".to_owned(),
                    line: 2,
                })
            );
        }
        assert_eq!(
            Unlike {
                file: "libx.abilist".to_owned(),
                line: 2,
            }
            .to_string(),
            "data/glibc-2.40/libx.abilist:2: the line is not `VERSION SYMBOL F` or `VERSION \
             SYMBOL D SIZE`"
        );
    }
}
