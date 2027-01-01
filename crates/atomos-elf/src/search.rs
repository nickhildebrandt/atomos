// SPDX-License-Identifier: Apache-2.0

//! What the dynamic loader loads to start a program, out of a tree of
//! files: glibc's `ld.so`, as ld.so(8) and its `dl-load.c` say it. Its
//! interpreter first; then, breadth first, every library each object
//! names in its `DT_NEEDED`, each found once:
//!
//! 1. by an object already loaded that is known by the name -- its own
//!    (`DT_SONAME`), the name it was asked for by, or the interpreter's
//!    path --, so that a second need of a library is the first one's;
//! 2. else in the directories of each object's `DT_RPATH`, from the one
//!    that names the library up the chain of objects that loaded it to the
//!    program, where the one that names it has no `DT_RUNPATH`;
//! 3. else in the directories of its `DT_RUNPATH`, for its own needs only;
//! 4. else in the system's directories ([`Loader`]).
//!
//! `$ORIGIN` in a directory is where the object that names it was found
//! -- for the program, where it really is, every link followed, as the
//! kernel says it in `/proc/self/exe`. A file found that is an object of
//! another class or for another machine is passed over, and the search
//! goes on, as the loader's `open_verify` does; any other file it cannot
//! read ends the search, as it ends the loader's. What the loader decides
//! on the machine rather than from the tree is refused where the search
//! reaches it, never guessed: a directory relative to the working
//! directory, `$LIB` and `$PLATFORM`, and a library a `glibc-hwcaps`
//! directory holds a copy of for some processors.
//!
//! `LD_LIBRARY_PATH` and `LD_PRELOAD` are a person's, not a tree's: no
//! service of atomos sets them, and the build reads neither.

use std::collections::{BTreeMap, VecDeque};

use super::{Error, Object};

/// The directories the loader searches last, in its order: where its cache
/// lists a library, and then the directories glibc was built to trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loader {
    /// Each directory, by its absolute path.
    pub directories: Vec<String>,
}

impl Loader {
    /// The trusted directories of glibc as the base builds it for x86-64,
    /// multiarch, as `ld.so --help` lists them: the loader of a tree with
    /// no cache, as the initramfs is.
    #[must_use]
    pub fn trusted() -> Self {
        Self {
            directories: [
                "/lib/x86_64-linux-gnu",
                "/usr/lib/x86_64-linux-gnu",
                "/lib",
                "/usr/lib",
            ]
            .map(str::to_owned)
            .to_vec(),
        }
    }
}

/// The processor levels glibc looks for a library under first, in each
/// directory it searches (`glibc-hwcaps`, glibc 2.33).
const LEVELS: [&str; 3] = ["x86-64-v4", "x86-64-v3", "x86-64-v2"];

/// One object the loader loads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded<F> {
    /// The path it was found at, as the search named it: its `$ORIGIN` is
    /// the directory of this.
    pub path: String,
    /// What the tree said of it where it was found.
    pub found: F,
    /// What it asks for.
    pub object: Object,
    /// The object each of its `DT_NEEDED` names is met by, in its order:
    /// the name, and the index of the object in [`Closure::objects`].
    pub needs: Vec<(String, usize)>,
}

/// Everything the loader loads to start a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closure<F> {
    /// The program first, its interpreter next where it names one, then
    /// every library in the order the loader loads them.
    pub objects: Vec<Loaded<F>>,
}

atomos_error::error! {
    /// Why the loader cannot start a program out of the tree, or why the tree
    /// does not say what it would load.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unmet {
        /// A file the loader loads is no object it can read.
        #[error("{path} is no object the loader reads")]
        Unreadable {
            /// Where it is.
            path: String,
            /// What is wrong with it.
            #[source]
            why: Error,
        },
        /// The interpreter a program names is not in the tree.
        #[error("{path} names the interpreter {interpreter}, which is not there")]
        Interpreter {
            /// The program.
            path: String,
            /// The interpreter, as it names it.
            interpreter: String,
        },
        /// A library an object needs is nowhere the loader looks.
        #[error("{path} needs {library}, which is in none of {}", searched.join(", "))]
        Library {
            /// The object that needs it.
            path: String,
            /// The library, as its `DT_NEEDED` names it.
            library: String,
            /// Every directory the loader looked in, in its order.
            searched: Vec<String>,
        },
        /// A directory of an object's search path that only the machine
        /// decides: one relative to the working directory, or one that names
        /// `$LIB` or `$PLATFORM`.
        #[error(
            "{path} searches {directory}, which the machine decides rather than the tree: a \
             directory relative to where the program is started, or one with $LIB or $PLATFORM"
        )]
        Undetermined {
            /// The object.
            path: String,
            /// The directory, as its search path writes it.
            directory: String,
        },
        /// A library the tree holds a copy of for some processors, which the
        /// loader chooses on the machine.
        #[error("{path} is a copy of a library for some processors, which the machine chooses")]
        Levelled {
            /// The copy.
            path: String,
        },
    }
}

/// What the loader loads to start the program at `path` -- where it really
/// is, every link followed --, whose bytes are `program`, out of the tree
/// `find` looks in: `find` gives, for a path,
/// what the tree says of the regular file there -- through every link on
/// the way, as the kernel opens it -- and its bytes, or nothing. What it
/// says is the file's identity, by which the loader knows a file it
/// reaches by two paths for one object.
///
/// # Errors
///
/// [`Unmet`]: what the loader would not find, or what only the machine
/// decides.
pub fn closure<'t, F: PartialEq>(
    path: &str,
    found: F,
    program: &[u8],
    loader: &Loader,
    find: impl Fn(&str) -> Option<(F, &'t [u8])>,
) -> Result<Closure<F>, Unmet> {
    let unreadable = |path: &str| {
        let path = path.to_owned();
        move |why| Unmet::Unreadable { path, why }
    };
    let object = super::read(program).map_err(unreadable(path))?;
    let mut objects = vec![Loaded {
        path: path.to_owned(),
        found,
        object,
        needs: Vec::new(),
    }];
    // Each object by the names it is known by, and each by its loader.
    let mut known: BTreeMap<String, usize> = BTreeMap::new();
    let mut loaders: Vec<Option<usize>> = vec![None];
    known.insert(path.to_owned(), 0);
    if let Some(interpreter) = objects[0].object.interpreter.clone() {
        let (found, bytes) = find(&interpreter).ok_or_else(|| Unmet::Interpreter {
            path: path.to_owned(),
            interpreter: interpreter.clone(),
        })?;
        let object = super::read(bytes).map_err(unreadable(&interpreter))?;
        known.insert(interpreter.clone(), 1);
        if let Some(soname) = object.soname.clone() {
            known.entry(soname).or_insert(1);
        }
        objects.push(Loaded {
            path: interpreter,
            found,
            object,
            needs: Vec::new(),
        });
        loaders.push(None);
    }
    let mut queue: VecDeque<usize> = VecDeque::from([0]);
    while let Some(index) = queue.pop_front() {
        let mut needs = Vec::new();
        for library in objects[index].object.needed.clone() {
            if let Some(met) = known.get(&library) {
                needs.push((library, *met));
                continue;
            }
            let directories = searched(&objects, &loaders, index, loader);
            let (at, found, object) =
                first(&directories, &library, &find).ok_or_else(|| Unmet::Library {
                    path: objects[index].path.clone(),
                    library: library.clone(),
                    searched: directories.iter().flatten().cloned().collect(),
                })??;
            // The same file reached by another path is the object loaded
            // already, as the loader knows a file by its identity.
            if let Some(met) = objects.iter().position(|each| each.found == found) {
                known.insert(library.clone(), met);
                needs.push((library, met));
                continue;
            }
            // A name an object loaded before is known by stays that one's:
            // the loader asks the objects in the order it loaded them.
            let met = objects.len();
            known.insert(library.clone(), met);
            if let Some(soname) = object.soname.clone() {
                known.entry(soname).or_insert(met);
            }
            objects.push(Loaded {
                path: at,
                found,
                object,
                needs: Vec::new(),
            });
            loaders.push(Some(index));
            queue.push_back(met);
            needs.push((library, met));
        }
        objects[index].needs = needs;
    }
    Ok(Closure { objects })
}

/// The first file of `library` in `directories` that is an object the
/// loader reads, where it was found, and what the tree said of it; a copy
/// for some processors beside it refused, and a directory the search
/// reaches that only the machine decides.
fn first<'t, F>(
    directories: &[Result<String, Unmet>],
    library: &str,
    find: &impl Fn(&str) -> Option<(F, &'t [u8])>,
) -> Option<Result<(String, F, Object), Unmet>> {
    for directory in directories {
        let directory = match directory {
            Ok(directory) => directory,
            Err(undetermined) => return Some(Err(undetermined.clone())),
        };
        for level in LEVELS {
            let copy = format!("{directory}/glibc-hwcaps/{level}/{library}");
            if find(&copy).is_some() {
                return Some(Err(Unmet::Levelled { path: copy }));
            }
        }
        let path = format!("{directory}/{library}");
        let Some((found, bytes)) = find(&path) else {
            continue;
        };
        match super::read(bytes) {
            Ok(object) => return Some(Ok((path, found, object))),
            // One for another class or machine the loader passes by and
            // searches on (`open_verify`); anything else ends its search.
            Err(why) if why.foreign() => {}
            Err(why) => return Some(Err(Unmet::Unreadable { path, why })),
        }
    }
    None
}

/// The directories the loader searches for a need of the object `index`,
/// in its order: each said, or why only the machine says it -- which
/// matters only where the search reaches it. An empty entry of a search
/// path is the working directory (`fillin_rpath`), which only the machine
/// decides; a search path that is empty names none ([`super::read`]).
fn searched<F>(
    objects: &[Loaded<F>],
    loaders: &[Option<usize>],
    index: usize,
    loader: &Loader,
) -> Vec<Result<String, Unmet>> {
    let mut out = Vec::new();
    let own = &objects[index];
    let entries = |each: &Loaded<F>, path: &Option<Vec<String>>| {
        path.iter()
            .flatten()
            .map(|directory| expanded(&each.path, directory))
            .collect::<Vec<_>>()
    };
    if own.object.runpath.is_none() {
        let mut chain = Some(index);
        while let Some(at) = chain {
            out.extend(entries(&objects[at], &objects[at].object.rpath));
            chain = loaders[at];
        }
    }
    out.extend(entries(own, &own.object.runpath));
    out.extend(loader.directories.iter().cloned().map(Ok));
    out
}

/// A directory of `path`'s search path with its dynamic string tokens said
/// as `dl-load.c` says them: `$ORIGIN` or `${ORIGIN}` the directory `path`
/// is in, a `$` that begins no token itself (`$ORIGINAL` is none), and
/// `$LIB` and `$PLATFORM` the machine's.
fn expanded(path: &str, directory: &str) -> Result<String, Unmet> {
    let undetermined = || Unmet::Undetermined {
        path: path.to_owned(),
        directory: directory.to_owned(),
    };
    let origin = path.rsplit_once('/').map_or("", |(above, _)| above);
    let mut said = String::new();
    let mut rest = directory;
    while let Some(at) = rest.find('$') {
        said.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        match token(after) {
            Some(("ORIGIN", length)) => {
                said.push_str(origin);
                rest = &after[length..];
            }
            Some(_) => return Err(undetermined()),
            None => {
                said.push('$');
                rest = after;
            }
        }
    }
    said.push_str(rest);
    if !said.starts_with('/') {
        return Err(undetermined());
    }
    Ok(said.trim_end_matches('/').to_owned())
}

/// The dynamic string token `after` a `$` begins, with its length: its
/// name in braces, or its name followed by no letter, digit or `_`
/// (`is_dst`).
fn token(after: &str) -> Option<(&'static str, usize)> {
    ["ORIGIN", "PLATFORM", "LIB"].into_iter().find_map(|name| {
        if after
            .strip_prefix('{')
            .and_then(|inside| inside.strip_prefix(name))
            .is_some_and(|tail| tail.starts_with('}'))
        {
            return Some((name, name.len() + 2));
        }
        let tail = after.strip_prefix(name)?;
        (!tail.starts_with(|next: char| next.is_ascii_alphanumeric() || next == '_'))
            .then_some((name, name.len()))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_testkit::elf::Builder;

    use super::{Closure, Loaded, Loader, Unmet, closure};
    use crate::{Error, read};

    /// An object: its own name, what it needs, its `DT_RUNPATH` and its
    /// `DT_RPATH`, each where given.
    fn object(
        soname: Option<&str>,
        needed: &[&str],
        paths: (Option<&str>, Option<&str>),
    ) -> Vec<u8> {
        let mut fixture = Builder::new();
        for library in needed {
            fixture.named(1, library);
        }
        if let Some(soname) = soname {
            fixture.named(14, soname);
        }
        if let Some(runpath) = paths.0 {
            fixture.named(29, runpath);
        }
        if let Some(rpath) = paths.1 {
            fixture.named(15, rpath);
        }
        fixture.bytes()
    }

    /// A library of `soname` that needs `needed`.
    fn library(soname: &str, needed: &[&str]) -> Vec<u8> {
        object(Some(soname), needed, (None, None))
    }

    /// A program that names the interpreter and needs `needed`.
    fn program(needed: &[&str], paths: (Option<&str>, Option<&str>)) -> Vec<u8> {
        let mut fixture = Builder::new();
        fixture.interpreter("/lib64/ld-linux-x86-64.so.2");
        for library in needed {
            fixture.named(1, library);
        }
        if let Some(runpath) = paths.0 {
            fixture.named(29, runpath);
        }
        if let Some(rpath) = paths.1 {
            fixture.named(15, rpath);
        }
        fixture.bytes()
    }

    /// A tree of files, each by its path with its identity -- the path of
    /// the file a link ends at -- and its bytes.
    struct Tree(BTreeMap<String, (String, Vec<u8>)>);

    impl Tree {
        /// A tree with the interpreter at its multiarch path and the link to
        /// it at `/lib64`, as Debian lays them.
        fn new() -> Self {
            let mut tree = Self(BTreeMap::new());
            let interpreter = library("ld-linux-x86-64.so.2", &[]);
            tree.file(
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                interpreter,
            );
            tree.link(
                "/lib64/ld-linux-x86-64.so.2",
                "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            );
            tree
        }

        fn file(&mut self, path: &str, bytes: Vec<u8>) -> &mut Self {
            self.0.insert(path.to_owned(), (path.to_owned(), bytes));
            self
        }

        fn link(&mut self, path: &str, target: &str) -> &mut Self {
            let found = self.0[target].clone();
            self.0.insert(path.to_owned(), found);
            self
        }

        /// The file at `path`, its `.` and `..` taken as the kernel takes
        /// them, as `find` gives it.
        fn find(&self, path: &str) -> Option<(String, &[u8])> {
            let mut parts: Vec<&str> = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    _ => parts.push(part),
                }
            }
            let (found, bytes) = self.0.get(&format!("/{}", parts.join("/")))?;
            Some((found.clone(), bytes.as_slice()))
        }

        /// What the loader loads to start `bytes` at `path`, each object by
        /// the path it was found at and the paths of what it needs.
        fn closure(&self, path: &str, bytes: &[u8]) -> Result<Vec<(String, Vec<String>)>, Unmet> {
            let Closure { objects } =
                closure(path, path.to_owned(), bytes, &Loader::trusted(), |path| {
                    self.find(path)
                })?;
            Ok(objects
                .iter()
                .map(|Loaded { path, needs, .. }| {
                    let needs = needs
                        .iter()
                        .map(|(name, at)| format!("{name} {}", objects[*at].path))
                        .collect();
                    (path.clone(), needs)
                })
                .collect())
        }
    }

    fn said(path: &str, needs: &[&str]) -> (String, Vec<String>) {
        (
            path.to_owned(),
            needs.iter().map(|need| (*need).to_owned()).collect(),
        )
    }

    const LIBC: &str = "/usr/lib/x86_64-linux-gnu/libc.so.6";

    /// Verifies: REQ-IMAGE-4. Technique: state-transition. Oracle: specification.
    /// The loader loads a program's interpreter first, then every library
    /// breadth first, each once: a need met by an object already loaded by its
    /// own name, by the name it was asked for or by the interpreter's -- also
    /// when another path reaches the same file -- and else the first in the
    /// system's directories in their order (ld.so(8), "Search order"). Held to:
    /// ld.so(8) and glibc's `_dl_map_object_deps`.
    #[test]
    fn the_loader_loads_the_interpreter_then_each_library_once_breadth_first() {
        let mut tree = Tree::new();
        tree.file(LIBC, library("libc.so.6", &["ld-linux-x86-64.so.2"]))
            .file(
                "/usr/lib/x86_64-linux-gnu/libz.so.1",
                library("libz.so.1", &["libc.so.6"]),
            )
            // A copy further down the search, never reached.
            .file("/usr/lib/libz.so.1", library("libz.so.1", &["libnone.so"]))
            // The same file as libz, under another name.
            .link(
                "/lib/x86_64-linux-gnu/libz.so",
                "/usr/lib/x86_64-linux-gnu/libz.so.1",
            );
        let loaded = tree.closure(
            "/usr/bin/zcat",
            &program(&["libz.so.1", "libc.so.6", "libz.so"], (None, None)),
        );
        assert_eq!(
            loaded,
            Ok(vec![
                said(
                    "/usr/bin/zcat",
                    &[
                        "libz.so.1 /usr/lib/x86_64-linux-gnu/libz.so.1",
                        "libc.so.6 /usr/lib/x86_64-linux-gnu/libc.so.6",
                        "libz.so /usr/lib/x86_64-linux-gnu/libz.so.1",
                    ]
                ),
                said("/lib64/ld-linux-x86-64.so.2", &[]),
                said(
                    "/usr/lib/x86_64-linux-gnu/libz.so.1",
                    &["libc.so.6 /usr/lib/x86_64-linux-gnu/libc.so.6"]
                ),
                said(LIBC, &["ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2"]),
            ])
        );
        // A library the trusted directories hold first in /lib's.
        tree.file("/lib/x86_64-linux-gnu/libc.so.6", library("libc.so.6", &[]));
        let first = tree.closure("/usr/bin/true", &program(&["libc.so.6"], (None, None)));
        assert_eq!(
            first.map(|objects| objects[2].0.clone()),
            Ok("/lib/x86_64-linux-gnu/libc.so.6".to_owned())
        );
        // A name two objects are known by is the first's: a library whose
        // own name another loaded already has meets no need of that name.
        let mut named = Tree::new();
        let lib = "/usr/lib/x86_64-linux-gnu";
        named
            .file(LIBC, library("libc.so.6", &[]))
            .file(&format!("{lib}/libfoo.so.1"), library("libfoo.so.1", &[]))
            .file(&format!("{lib}/libcompat.so"), library("libfoo.so.1", &[]))
            .file(
                &format!("{lib}/libuser.so"),
                library("libuser.so", &["libfoo.so.1"]),
            );
        let both = named.closure(
            "/usr/bin/app",
            &program(&["libfoo.so.1", "libcompat.so", "libuser.so"], (None, None)),
        );
        assert_eq!(
            both.map(|objects| objects.last().cloned()),
            Ok(Some(said(
                &format!("{lib}/libuser.so"),
                &["libfoo.so.1 /usr/lib/x86_64-linux-gnu/libfoo.so.1"]
            )))
        );
        // A static program loads only itself.
        let static_program = Builder::new().bytes();
        assert_eq!(
            tree.closure("/usr/bin/busybox", &static_program),
            Ok(vec![said("/usr/bin/busybox", &[])])
        );
    }

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// `DT_RUNPATH` serves its own object's needs alone, with `$ORIGIN` its
    /// directory; `DT_RPATH` serves every object below it, unless the object
    /// that needs a library has a `DT_RUNPATH` (ld.so(8)). Held to: ld.so(8)
    /// and glibc's `_dl_map_object`.
    #[test]
    fn runpath_serves_its_own_object_and_rpath_every_object_below_it() {
        let mut tree = Tree::new();
        tree.file(LIBC, library("libc.so.6", &[]))
            .file(
                "/opt/app/lib/libapp.so.1",
                library("libapp.so.1", &["libhelp.so.1"]),
            )
            .file(
                "/opt/app/lib/libhelp.so.1",
                library("libhelp.so.1", &["libc.so.6"]),
            );
        // By its DT_RUNPATH, $ORIGIN said both ways: libapp is found, and
        // libhelp, which only libapp needs, is not.
        for origin in ["$ORIGIN/../lib", "${ORIGIN}/../lib/"] {
            let app = program(&["libapp.so.1"], (Some(origin), Some("/never")));
            assert_eq!(
                tree.closure("/opt/app/bin/app", &app),
                Err(Unmet::Library {
                    path: "/opt/app/bin/../lib/libapp.so.1".to_owned(),
                    library: "libhelp.so.1".to_owned(),
                    searched: Loader::trusted().directories,
                }),
                "{origin}"
            );
        }
        // By its DT_RPATH: both.
        let app = program(&["libapp.so.1"], (None, Some("/opt/app/bin/../lib")));
        let loaded = tree.closure("/opt/app/bin/app", &app).expect("loaded");
        assert_eq!(
            loaded
                .iter()
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>(),
            [
                "/opt/app/bin/app",
                "/lib64/ld-linux-x86-64.so.2",
                "/opt/app/bin/../lib/libapp.so.1",
                "/opt/app/bin/../lib/libhelp.so.1",
                LIBC,
            ]
        );
        // An object with a DT_RUNPATH of its own searches no DT_RPATH above
        // it.
        tree.file(
            "/opt/app/lib/libapp.so.1",
            object(
                Some("libapp.so.1"),
                &["libhelp.so.1"],
                (Some("/opt/x"), None),
            ),
        );
        let searched = tree.closure("/opt/app/bin/app", &app);
        assert!(
            matches!(&searched, Err(Unmet::Library { searched, .. })
                if searched.first().map(String::as_str) == Some("/opt/x")),
            "{searched:?}"
        );
    }

    /// Verifies: REQ-IMAGE-5. Technique: partition, boundary. Oracle: specification.
    /// What only the machine decides is refused, never guessed (the owner's
    /// 2026-12-23: detect, never repair): a directory relative to where a
    /// program is started -- an empty entry of a search path among them --,
    /// `$LIB` or `$PLATFORM`, and a library a processor level's directory
    /// holds a copy of. Held to: ld.so(8)'s dynamic string
    /// tokens and glibc-hwcaps.
    #[test]
    fn what_only_the_machine_decides_is_refused() {
        let mut tree = Tree::new();
        tree.file(LIBC, library("libc.so.6", &[]));
        for directory in [
            "lib",
            "$LIB/x",
            "/opt/${LIB}",
            "/opt/$PLATFORM",
            "$ORIGIN/$LIB",
            "$ORIGINAL/x",
        ] {
            let app = program(&["libc.so.6"], (Some(directory), None));
            assert_eq!(
                tree.closure("/usr/bin/app", &app),
                Err(Unmet::Undetermined {
                    path: "/usr/bin/app".to_owned(),
                    directory: directory.to_owned(),
                }),
                "{directory:?}"
            );
        }
        // An empty entry of a search path is the working directory
        // (`fillin_rpath`), where the search reaches it.
        tree.file("/opt/lib/libc.so.6", library("libc.so.6", &[]));
        for directory in ["::/opt/lib", "/opt/a:"] {
            let app = program(&["libc.so.6"], (Some(directory), None));
            assert_eq!(
                tree.closure("/usr/bin/app", &app),
                Err(Unmet::Undetermined {
                    path: "/usr/bin/app".to_owned(),
                    directory: String::new(),
                }),
                "{directory:?}"
            );
        }
        // What the search never reaches, or what names no directory, is
        // not asked: an entry after the directory that holds the library,
        // a search path that is empty, a `$` that begins no token.
        for directory in [
            "/opt/lib:lib",
            "/opt/lib::",
            "",
            "/opt/$ORIGINAL:/opt/lib",
            "${ORIGIN}/../../opt/lib",
        ] {
            let app = program(&["libc.so.6"], (Some(directory), None));
            assert_eq!(
                tree.closure("/usr/bin/app", &app)
                    .map(|objects| objects.last().map(|(path, _)| path.clone())),
                Ok(Some(if directory.is_empty() {
                    LIBC.to_owned()
                } else if directory.starts_with('$') {
                    "/usr/bin/../../opt/lib/libc.so.6".to_owned()
                } else {
                    "/opt/lib/libc.so.6".to_owned()
                })),
                "{directory:?}"
            );
        }
        // An empty `DT_RUNPATH` names no directory, and is there all the
        // same: no `DT_RPATH` is searched.
        let app = program(&["libc.so.6"], (Some(""), Some("/opt/lib")));
        assert_eq!(
            tree.closure("/usr/bin/app", &app)
                .map(|objects| objects.last().map(|(path, _)| path.clone())),
            Ok(Some(LIBC.to_owned()))
        );
        tree.file(
            "/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libc.so.6",
            library("libc.so.6", &[]),
        );
        assert_eq!(
            tree.closure("/usr/bin/app", &program(&["libc.so.6"], (None, None))),
            Err(Unmet::Levelled {
                path: "/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libc.so.6".to_owned()
            })
        );
    }

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// A library of another class or machine, whatever its file type, is
    /// passed by and the search goes on; any other file the loader cannot read stops it, as does an
    /// interpreter or a library nowhere (glibc's `open_verify`). Held to:
    /// glibc's dl-load.c.
    #[test]
    fn a_foreign_library_is_passed_by_and_anything_else_unreadable_stops_the_loader() {
        let mut tree = Tree::new();
        let mut i386 = library("libc.so.6", &[]);
        i386[4] = 1;
        let mut arm = library("libc.so.6", &[]);
        arm[0x12] = 183;
        tree.file("/lib/x86_64-linux-gnu/libc.so.6", i386)
            .file("/usr/lib/x86_64-linux-gnu/libc.so.6", arm)
            .file("/lib/libc.so.6", library("libc.so.6", &[]));
        let app = program(&["libc.so.6"], (None, None));
        assert_eq!(
            tree.closure("/usr/bin/app", &app)
                .map(|objects| objects[2].0.clone()),
            Ok("/lib/libc.so.6".to_owned())
        );
        // An object file and a core of another machine are passed by too,
        // the machine judged before the file type as glibc's `open_verify`
        // judges it (roadmap M15.146); an object file of this machine stops
        // the search.
        let typed = |kind: u8, machine: u8| {
            let mut file = library("libc.so.6", &[]);
            file[0x10] = kind;
            file[0x12] = machine;
            file
        };
        let mut typed_tree = Tree::new();
        typed_tree
            .file("/lib/x86_64-linux-gnu/libc.so.6", typed(1, 183))
            .file("/usr/lib/x86_64-linux-gnu/libc.so.6", typed(4, 183))
            .file("/lib/libc.so.6", library("libc.so.6", &[]));
        assert_eq!(
            typed_tree
                .closure("/usr/bin/app", &app)
                .map(|objects| objects[2].0.clone()),
            Ok("/lib/libc.so.6".to_owned())
        );
        typed_tree.file("/lib/x86_64-linux-gnu/libc.so.6", typed(1, 62));
        assert_eq!(
            typed_tree.closure("/usr/bin/app", &app),
            Err(Unmet::Unreadable {
                path: "/lib/x86_64-linux-gnu/libc.so.6".to_owned(),
                why: Error::NotProgram,
            })
        );
        // The same 32-bit library cut to 40 bytes, shorter than the file
        // header: glibc's `open_verify` refuses it as too short before it
        // reads its class, and the load fails -- never passed by for the
        // whole library further on (the review of elfleaf, finding 2).
        let mut cut = Tree::new();
        let mut i386 = library("libc.so.6", &[]);
        i386[4] = 1;
        i386.truncate(40);
        cut.file("/lib/x86_64-linux-gnu/libc.so.6", i386)
            .file("/lib/libc.so.6", library("libc.so.6", &[]));
        assert_eq!(
            cut.closure("/usr/bin/app", &app),
            Err(Unmet::Unreadable {
                path: "/lib/x86_64-linux-gnu/libc.so.6".to_owned(),
                why: Error::HeaderCut,
            })
        );
        // A linker script where a library is looked for.
        tree.file(
            "/lib/x86_64-linux-gnu/libc.so.6",
            b"GROUP ( libc.so.6 )".to_vec(),
        );
        assert_eq!(
            tree.closure("/usr/bin/app", &app),
            Err(Unmet::Unreadable {
                path: "/lib/x86_64-linux-gnu/libc.so.6".to_owned(),
                why: Error::NotElf,
            })
        );
        assert_eq!(
            tree.closure("/usr/bin/app", b"#!/bin/sh\n"),
            Err(Unmet::Unreadable {
                path: "/usr/bin/app".to_owned(),
                why: Error::NotElf,
            })
        );
        let mut nowhere = Tree::new();
        nowhere.0.clear();
        assert_eq!(
            nowhere.closure("/usr/bin/app", &app),
            Err(Unmet::Interpreter {
                path: "/usr/bin/app".to_owned(),
                interpreter: "/lib64/ld-linux-x86-64.so.2".to_owned(),
            })
        );
        // A loader cut short after its magic: a header that stops.
        nowhere.file("/lib64/ld-linux-x86-64.so.2", b"\x7fELF".to_vec());
        assert_eq!(
            nowhere.closure("/usr/bin/app", &app),
            Err(Unmet::Unreadable {
                path: "/lib64/ld-linux-x86-64.so.2".to_owned(),
                why: Error::HeaderCut,
            })
        );
        let missing = Tree::new().closure("/usr/bin/app", &app);
        assert_eq!(
            missing.map_err(|unmet| atomos_error::said(&unmet)),
            Err(
                "/usr/bin/app needs libc.so.6, which is in none of /lib/x86_64-linux-gnu, \
                 /usr/lib/x86_64-linux-gnu, /lib, /usr/lib"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-IMAGE-4. Technique: partition. Oracle: specification.
    /// The system's directories are glibc's trusted ones, in the order `ld.so
    /// --help` lists them on the base. Held to: glibc's ld.so --help on Debian
    /// 13, which the build VMs run.
    #[test]
    fn the_system_s_directories_are_glibc_s_trusted_ones_in_its_order() {
        assert_eq!(
            Loader::trusted().directories,
            [
                "/lib/x86_64-linux-gnu",
                "/usr/lib/x86_64-linux-gnu",
                "/lib",
                "/usr/lib"
            ]
        );
        // And a program read by the closure is read as read reads it.
        let app = program(&["libc.so.6"], (None, None));
        let mut tree = Tree::new();
        tree.file(LIBC, library("libc.so.6", &[]));
        let Closure { objects } = closure(
            "/usr/bin/app",
            "/usr/bin/app".to_owned(),
            &app,
            &Loader::trusted(),
            |path| tree.find(path),
        )
        .expect("loaded");
        assert_eq!(objects[0].object, read(&app).expect("read"));
    }
}
