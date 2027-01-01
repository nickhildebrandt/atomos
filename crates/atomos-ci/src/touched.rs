// SPDX-License-Identifier: Apache-2.0

//! The packages a change touched since `develop` (the rulescost2 block;
//! the coordinator's ruling of 2026-12-29, measurement 0220): a tool that
//! judges each package of the workspace from that package's own files --
//! rustfmt, cargo-machete -- judges in the commit tier only the packages
//! the change touched, and the others stand on `develop`'s verdict.
//!
//! The change is the tree against its base: the newest of its ancestors
//! that is a commit of `develop` (`git merge-base HEAD develop`), for a
//! stacked line too, so that everything between `develop` and the tree is
//! judged and no line below it has to be known green. `develop` is green
//! for both tools: nothing lands on it but through stage 1, which judges
//! both. A package is touched where a file under its directory differs
//! from the base -- added, changed, removed, or renamed, which is a
//! removal and an addition -- or where a `#[path]` of its Rust reaches a
//! file out of its directory that differs: rustfmt follows the attribute,
//! and formats no file `include!` names. Only a tree with a staged or
//! changed file is judged so -- a block's; a clean tree, HEAD as it
//! stands, is a commit judged -- a train's, a landing's tip, a
//! contributor's -- and judged whole, by itself, with no variable to
//! remember. Every package is judged too where the change touches a file
//! the job reads for every package ([`Reads`]), and where there is no such
//! base. The job's log says first which of the two it was, and against
//! which ancestor. Stages 2 and 3, and the feature and release tiers,
//! judge every package.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::repository;

/// A package of the workspace: its name, and its directory from the root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Its name, as `cargo -p` takes it.
    pub name: String,
    /// Its directory from the workspace's root, with no `/` at its end.
    pub directory: String,
}

atomos_error::error! {
    /// Why the workspace's packages could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A manifest could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The manifest.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A manifest is no manifest Cargo reads.
        #[error("{} is no manifest the driver reads", path.display())]
        Unmanifested {
            /// The manifest.
            path: PathBuf,
            /// Why.
            #[source]
            source: atomos_cargo_workspace::Error,
        },
        /// The workspace's members could not be found.
        #[error("the workspace's members could not be found")]
        Members(#[from] atomos_cargo_workspace::members::Error),
    }
}

/// Every member of the workspace whose root `root` is, by the manifests in
/// it, in Cargo's order; a member with no `[package]` name is none.
///
/// # Errors
///
/// A manifest could not be read or is none; the members could not be
/// found.
pub fn members(root: &Path) -> Result<Vec<Package>, Error> {
    let manifest = |path: PathBuf| {
        let text = std::fs::read_to_string(&path).map_err(|source| Error::Unread {
            path: path.clone(),
            source,
        })?;
        atomos_cargo_workspace::manifest::read(&text)
            .map_err(|source| Error::Unmanifested { path, source })
    };
    let workspace = manifest(root.join("Cargo.toml"))?;
    let mut packages = Vec::new();
    for directory in atomos_cargo_workspace::members::found(root, &workspace)? {
        let read = manifest(root.join(&directory).join("Cargo.toml"))?;
        if let Some(name) = read.name {
            packages.push(Package {
                name,
                directory: directory.to_string_lossy().trim_end_matches('/').to_owned(),
            });
        }
    }
    Ok(packages)
}

/// The package of `packages` whose directory holds the file at `path`, from
/// the root -- the innermost where one package's lies in another's -- as
/// the workspace's manifests lay them, flat or in a place after the move
/// (roadmap M3.82); none for a path of no package's.
#[must_use]
pub fn home<'p>(packages: &'p [Package], path: &str) -> Option<&'p Package> {
    packages
        .iter()
        .filter(|package| {
            path.strip_prefix(package.directory.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|package| package.directory.len())
}

/// What a job reads for every package beside each package's own files,
/// which, changed, makes it judge every package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reads {
    /// Files by their path from the root.
    pub files: &'static [&'static str],
    /// Files by their name, at any depth out of every package: a
    /// configuration a tool looks for in every directory above a file.
    pub named: &'static [&'static str],
    /// Whether a package's Rust may read files out of its directory by
    /// `#[path]`: rustfmt follows the attribute, cargo-machete reads the
    /// files under the directory it is given alone.
    pub follows_paths: bool,
}

/// What a change's tree is judged as: every package, and why, or the
/// packages it touched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Every package, for the reason said.
    Whole(String),
    /// The packages the change touched since `base`, in the order the
    /// packages were given; `standing` the others, on `develop`'s verdict.
    Packages {
        /// The base, a commit of `develop`.
        base: String,
        /// The packages judged.
        judged: Vec<Package>,
        /// How many stand on `develop`'s verdict.
        standing: usize,
    },
}

impl Judged {
    /// What a job's log says of it.
    #[must_use]
    pub fn said(&self) -> String {
        match self {
            Self::Whole(why) => format!("        every package judged: {why}"),
            Self::Packages {
                base,
                judged,
                standing,
            } => format!(
                "        {} package(s) judged: the tree has staged or changed files, judged \
                 against its newest ancestor on develop, {}; {standing} stand on develop's \
                 verdict",
                judged.len(),
                base.get(..12).unwrap_or(base)
            ),
        }
    }
}

/// How a job reads the change: the index, as its files are written out
/// for it ([`crate::deps`]), or the working tree, files Git does not track
/// but does not ignore among them (rustfmt's `cargo fmt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// The index.
    Index,
    /// The working tree.
    WorkingTree,
}

atomos_error::error! {
    /// Why what a change touched could not be read: every package is judged.
    #[derive(Debug)]
    enum Unjudged {
        /// No commit of develop is an ancestor of HEAD.
        #[error(
            "the tree has no ancestor on develop -- no branch develop, no commit, or no history shared with it"
        )]
        Baseless,
        /// Git could not say what was asked.
        #[error("{what} could not be read")]
        Unread {
            /// What was asked.
            what: &'static str,
            /// Why.
            #[source]
            source: repository::Error,
        },
    }
}

/// What the commit tier judges of `packages` of the repository at `root`,
/// for a job that `reads` so, reading the change as `reading` says: every
/// package, and why, where what the change touched could not be read.
#[must_use]
pub fn judged(root: &Path, packages: &[Package], reads: &Reads, reading: Reading) -> Judged {
    judging(root, packages, reads, reading)
        .unwrap_or_else(|why| Judged::Whole(atomos_error::said(&why)))
}

/// What [`judged`] judges, or why it could not.
fn judging(
    root: &Path,
    packages: &[Package],
    reads: &Reads,
    reading: Reading,
) -> Result<Judged, Unjudged> {
    let asked = |what: &'static str, arguments: &[&str]| {
        repository::asked(root, arguments, None).map_err(|source| Unjudged::Unread { what, source })
    };
    let base = asked("develop", &["merge-base", "HEAD", "refs/heads/develop"])
        .map_err(|_| Unjudged::Baseless)?;
    let base = String::from_utf8_lossy(&base).trim().to_owned();
    let cached = reading == Reading::Index;
    // A clean tree -- HEAD as it stands, no tracked file staged or changed
    // -- is a commit judged: a train's, a landing's tip, a contributor's.
    if asked(
        "what the tree changes against HEAD",
        &diffed(cached, "HEAD"),
    )?
    .is_empty()
    {
        return Ok(Judged::Whole(format!(
            "the tree is clean, HEAD's commit as it stands (its newest ancestor on develop: {})",
            base.get(..12).unwrap_or(&base)
        )));
    }
    let mut changed: BTreeSet<String> =
        repository::names(&asked("the change since develop", &diffed(cached, &base))?)
            .into_iter()
            .collect();
    if reading == Reading::WorkingTree {
        let untracked = asked(
            "the files Git does not track",
            &["ls-files", "-z", "--others", "--exclude-standard"],
        )?;
        changed.extend(repository::names(&untracked));
    }
    let pattern = "path[[:space:]]*=[[:space:]]*\"[^\"]*\"";
    let grep = [
        "grep",
        "--no-color",
        "-z",
        "-o",
        "-E",
        pattern,
        "--",
        "*.rs",
    ];
    let reaching = if reads.follows_paths {
        matched(repository::asked(root, &grep, None))?
    } else {
        Vec::new()
    };
    Ok(of_change(packages, reads, &base, &changed, &reaching))
}

/// What `git grep` for the `#[path]`s said, `said`, as the files and the
/// values it found ([`reaches`]): none where it found none, ending with 1
/// and saying nothing.
fn matched(said: Result<Vec<u8>, repository::Error>) -> Result<Vec<(String, String)>, Unjudged> {
    match said {
        Ok(said) => Ok(reaches(&said)),
        Err(repository::Error::Refused { said, .. }) if said.is_empty() => Ok(Vec::new()),
        Err(source) => Err(Unjudged::Unread {
            what: "the paths the packages' Rust reaches",
            source,
        }),
    }
}

/// `git diff`'s arguments for the names of what differs from `against`:
/// the index's where `cached`, else the working tree's.
fn diffed(cached: bool, against: &str) -> Vec<&str> {
    let mut arguments = vec!["diff"];
    if cached {
        arguments.push("--cached");
    }
    arguments.extend(["--name-only", "-z", "--no-renames", against, "--"]);
    arguments
}

/// The packages `changed` since `base` touched, of `packages`, for a job
/// that `reads` so; `reaching` each file of Rust with a `#[path]` value
/// that climbs out of its directory, by the file's path and the value. A
/// configuration the job reads by its name, changed inside a package,
/// touches every package under its directory, those nested in it too, as
/// the tool takes the nearest one above each file. A `#[path]` touches its
/// package where a changed file is one it may name from its file's
/// directory or its module's ([`reached`]), or from a module declared
/// inside the file, at any depth: one whose path ends with the value's
/// own part ([`named_by`]).
fn of_change(
    packages: &[Package],
    reads: &Reads,
    base: &str,
    changed: &BTreeSet<String>,
    reaching: &[(String, String)],
) -> Judged {
    if changed.is_empty() {
        return Judged::Whole(format!("the tree holds no change since develop's {base}"));
    }
    for path in changed {
        let name = path.rsplit('/').next().unwrap_or(path);
        let shared = reads.files.contains(&path.as_str())
            || (reads.named.contains(&name) && home(packages, path).is_none());
        if shared {
            return Judged::Whole(format!(
                "the change touches {path}, which the job reads for every package"
            ));
        }
    }
    let mut touched: BTreeSet<&str> = changed
        .iter()
        .filter_map(|path| home(packages, path).map(|package| package.name.as_str()))
        .collect();
    for path in changed {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        if reads.named.contains(&name) {
            touched.extend(
                packages
                    .iter()
                    .filter(|package| package.directory.starts_with(&format!("{directory}/")))
                    .map(|package| package.name.as_str()),
            );
        }
    }
    for (file, value) in reaching {
        let Some(package) = home(packages, file) else {
            continue;
        };
        let tail = named_by(value);
        if reached(file, value)
            .iter()
            .any(|target| changed.contains(target))
            || changed
                .iter()
                .any(|path| path == tail || path.ends_with(&format!("/{tail}")))
        {
            touched.insert(&package.name);
        }
    }
    let judged: Vec<Package> = packages
        .iter()
        .filter(|package| touched.contains(package.name.as_str()))
        .cloned()
        .collect();
    Judged::Packages {
        base: base.to_owned(),
        standing: packages.len() - judged.len(),
        judged,
    }
}

/// The `#[path]` values `git grep -z -o` said, `said`, that climb out of
/// their file's directory -- `..` in them, or a `/` first -- each with its
/// file. Read as text, a string that only looks like such an attribute
/// counts too: its target is judged as one would be.
fn reaches(said: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(said)
        .lines()
        .filter_map(|line| {
            let (file, matched) = line.split_once('\0')?;
            let value = matched.split('"').nth(1)?;
            (value.starts_with('/') || value.contains(".."))
                .then(|| (file.to_owned(), value.to_owned()))
        })
        .collect()
}

/// The files from the root a `#[path]` of `value` in the Rust file `file`
/// may name: relative to the file's directory, or to the directory of its
/// module's own files, as rustc takes it for a module declared inside a
/// file that is no module's root; none that climbs above the root.
fn reached(file: &str, value: &str) -> Vec<String> {
    let directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
    let stem = file
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".rs"))
        .unwrap_or_default();
    let mut from = vec![directory.to_owned()];
    if !matches!(stem, "mod" | "lib" | "main") && !stem.is_empty() {
        from.push(if directory.is_empty() {
            stem.to_owned()
        } else {
            format!("{directory}/{stem}")
        });
    }
    from.iter().filter_map(|from| normal(from, value)).collect()
}

/// The part of a `#[path]` `value` that names a file below where it
/// climbs to: `value` without its leading `.` and `..`. A module declared
/// inside a file takes its `#[path]` from a directory below the file's own,
/// as deep as it nests, which the file's text alone does not say; so a
/// file whose path ends with this part is one the value may name.
fn named_by(value: &str) -> &str {
    let mut rest = value;
    while let Some(after) = rest.strip_prefix("../").or_else(|| rest.strip_prefix("./")) {
        rest = after;
    }
    rest
}

/// `value` taken from the directory `from`, both from the root, its `.`
/// and `..` resolved: none where it starts at `/` -- out of the
/// repository -- or climbs above the root.
fn normal(from: &str, value: &str) -> Option<String> {
    if value.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = from.split('/').filter(|part| !part.is_empty()).collect();
    for part in value.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;

    use super::{Judged, Package, Reading, Reads, matched, normal, of_change, reached, reaches};

    const READS: Reads = Reads {
        files: &["Cargo.toml", "rust-toolchain.toml"],
        named: &["rustfmt.toml"],
        follows_paths: true,
    };

    fn packages() -> Vec<Package> {
        ["a", "b", "c"]
            .iter()
            .map(|name| Package {
                name: format!("atomos-{name}"),
                directory: format!("crates/atomos-{name}"),
            })
            .collect()
    }

    fn judged(changed: &[&str], reaching: &[(&str, &str)]) -> Judged {
        let changed: BTreeSet<String> = changed.iter().map(|path| (*path).to_owned()).collect();
        let reaching: Vec<(String, String)> = reaching
            .iter()
            .map(|(file, value)| ((*file).to_owned(), (*value).to_owned()))
            .collect();
        of_change(&packages(), &READS, "base", &changed, &reaching)
    }

    fn names(judged: &Judged) -> Vec<String> {
        match judged {
            Judged::Whole(why) => vec![format!("whole: {why}")],
            Judged::Packages { judged, .. } => {
                judged.iter().map(|package| package.name.clone()).collect()
            }
        }
    }

    /// Verifies: REQ-CI-499 (the packages a change touched). Technique:
    /// partition, over a workspace of three packages and the paths a
    /// change may touch. Oracle: specification -- a package is judged
    /// where a file of its own or one its `#[path]` reaches changed, every
    /// package where a file the job reads for all changed or nothing did.
    #[test]
    fn the_packages_a_change_touched_are_judged_and_a_shared_file_judges_every_one() {
        // Partition: a package's own file; a file in no package that no
        // package reads; a shared file by its path; a configuration by
        // its name out of every package, and inside one; a file a
        // package's #[path] reaches, out of its directory or in another's;
        // a removed package's file; no change at all.
        assert_eq!(
            names(&judged(&["crates/atomos-a/src/lib.rs"], &[])),
            ["atomos-a"]
        );
        assert_eq!(
            names(&judged(&["docs/x.md", "crates/atomos-b/Cargo.toml"], &[])),
            ["atomos-b"]
        );
        assert_eq!(
            names(&judged(&["crates/gone/src/lib.rs"], &[])),
            Vec::<String>::new()
        );
        for shared in ["Cargo.toml", "rust-toolchain.toml", "crates/rustfmt.toml"] {
            assert_eq!(
                names(&judged(&[shared, "crates/atomos-a/src/lib.rs"], &[])),
                [format!(
                    "whole: the change touches {shared}, which the job reads for every package"
                )]
            );
        }
        assert_eq!(
            names(&judged(&["crates/atomos-c/rustfmt.toml"], &[])),
            ["atomos-c"]
        );
        let reaching = [("crates/atomos-c/src/lib.rs", "../../../shared/x.rs")];
        assert_eq!(names(&judged(&["shared/x.rs"], &reaching)), ["atomos-c"]);
        assert_eq!(
            names(&judged(&["shared/y.rs"], &reaching)),
            Vec::<String>::new()
        );
        let across = [
            ("crates/atomos-c/src/lib.rs", "../../atomos-a/x.rs"),
            ("tools/build.rs", "../crates/atomos-b/x.rs"),
        ];
        assert_eq!(
            names(&judged(&["crates/atomos-a/x.rs"], &across)),
            ["atomos-a", "atomos-c"]
        );
        assert_eq!(
            names(&judged(&[], &[])),
            ["whole: the tree holds no change since develop's base"]
        );
        assert!(matches!(
            judged(&["crates/atomos-a/src/lib.rs"], &[]),
            Judged::Packages { standing: 2, .. }
        ));
        // A module declared inside lib.rs, `mod m { #[path = ...] mod x; }`,
        // takes its path from crates/atomos-c/src/m: crates/shared/x.rs.
        let inline = [("crates/atomos-c/src/lib.rs", "../../../shared/x.rs")];
        assert_eq!(
            names(&judged(&["crates/shared/x.rs"], &inline)),
            ["atomos-c"]
        );
    }

    /// Verifies: REQ-CI-499 (a package nested in another). Technique:
    /// partition, a configuration changed in the outer package, in the
    /// inner, and out of both. Oracle: specification -- the tool takes
    /// the nearest configuration above each file, so a change to one
    /// touches every package under its directory.
    #[test]
    fn a_configuration_changed_in_a_package_touches_the_packages_nested_in_it() {
        let packages: Vec<Package> = [("outer", "crates/outer"), ("inner", "crates/outer/inner")]
            .iter()
            .map(|(name, directory)| Package {
                name: (*name).to_owned(),
                directory: (*directory).to_owned(),
            })
            .collect();
        let judged = |changed: &str| {
            let changed: BTreeSet<String> = [changed.to_owned()].into();
            names(&of_change(&packages, &READS, "base", &changed, &[]))
        };
        assert_eq!(judged("crates/outer/rustfmt.toml"), ["outer", "inner"]);
        assert_eq!(judged("crates/outer/inner/rustfmt.toml"), ["inner"]);
        assert_eq!(judged("crates/outer/src/lib.rs"), ["outer"]);
        assert_eq!(super::named_by("./../.././x/../y.rs"), "x/../y.rs");
    }

    /// Verifies: REQ-CI-499 (the package a file lies in). Technique:
    /// partition over where a package lies: flat, in a domain, in a
    /// component, and a name another begins with. Oracle: the domains'
    /// layout (roadmap M3.82) -- a file is its package's wherever the
    /// manifests lay the package, and no other's.
    #[test]
    fn a_file_is_its_package_s_flat_or_in_its_place() {
        let packages: Vec<Package> = [
            ("atomos-a", "crates/atomos-a"),
            ("atomos-b", "crates/foundation/atomos-b"),
            ("atomos-c", "crates/desktop/apps/clocks/atomos-c"),
        ]
        .iter()
        .map(|(name, directory)| Package {
            name: (*name).to_owned(),
            directory: (*directory).to_owned(),
        })
        .collect();
        let home = |path: &str| super::home(&packages, path).map(|package| package.name.as_str());
        assert_eq!(home("crates/atomos-a/src/lib.rs"), Some("atomos-a"));
        assert_eq!(
            home("crates/foundation/atomos-b/Cargo.toml"),
            Some("atomos-b")
        );
        assert_eq!(
            home("crates/desktop/apps/clocks/atomos-c/tests/window.rs"),
            Some("atomos-c")
        );
        assert_eq!(home("crates/foundation/atomos-bb/src/lib.rs"), None);
        assert_eq!(home("crates/desktop/apps/clocks/po/LINGUAS"), None);
        assert_eq!(home("crates/foundation/atomos-b"), None);
    }

    /// Verifies: REQ-CI-499. Technique: partition of what `git grep`
    /// said. Oracle: specification -- a match read, nothing matched none,
    /// any other refusal the paths unread, which judges every package.
    #[test]
    fn what_the_search_for_paths_said_is_read_or_unread() {
        let refused = |said: &str| {
            Err(crate::repository::Error::Refused {
                asked: "git grep".to_owned(),
                said: said.to_owned(),
            })
        };
        assert_eq!(
            matched(Ok(b"crates/x/src/lib.rs\0path = \"../y.rs\"\n".to_vec())).ok(),
            Some(vec![(
                "crates/x/src/lib.rs".to_owned(),
                "../y.rs".to_owned()
            )])
        );
        assert_eq!(matched(refused("")).ok(), Some(Vec::new()));
        assert!(matches!(
            matched(refused("fatal: bad pattern")),
            Err(super::Unjudged::Unread { .. })
        ));
    }

    /// Verifies: REQ-CI-499. Technique: partition of a workspace's
    /// manifests. Oracle: specification -- each member named by its
    /// package, a member with no name none, a manifest unread or no
    /// manifest an error.
    #[test]
    fn the_members_are_read_from_the_manifests() {
        let root = tempfile::tempdir().expect("a directory");
        let write = |path: &str, text: &str| {
            let path = root.path().join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("the directory");
            std::fs::write(path, text).expect("the file");
        };
        assert!(matches!(
            super::members(root.path()),
            Err(super::Error::Unread { .. })
        ));
        write("Cargo.toml", "[workspace\n");
        assert!(matches!(
            super::members(root.path()),
            Err(super::Error::Unmanifested { .. })
        ));
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/a\", \"crates/b\"]\n",
        );
        write("crates/a/Cargo.toml", "[package]\nname = \"a\"\n");
        write("crates/b/Cargo.toml", "[lib]\npath = \"x.rs\"\n");
        let members = super::members(root.path()).expect("the members");
        assert_eq!(
            members
                .iter()
                .map(|package| (package.name.as_str(), package.directory.as_str()))
                .collect::<Vec<_>>(),
            [("a", "crates/a")]
        );
    }

    /// Git asked in `directory`, which must agree; a commit by a name of
    /// the test's own and no address.
    pub(crate) fn git(directory: &std::path::Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=atomos",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(directory)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(said.status.success(), "{said:?}");
    }

    /// Verifies: REQ-CI-499 (which trees are judged whole). Technique:
    /// state-transition over a repository: no commit, no branch develop, a
    /// clean tree, a staged change, a change in the working tree alone, a
    /// file Git does not track, a `#[path]` that climbs to a changed file.
    /// Oracle: specification -- a tree with a staged or changed file is
    /// judged by the packages it touched since develop, every other whole,
    /// each saying why.
    #[test]
    fn a_clean_tree_is_judged_whole_and_a_changed_one_by_what_it_touched() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        };
        let said = |reading| names(&super::judged(root, &packages(), &READS, reading));
        git(root, &["init", "-q", "-b", "main"]);
        assert!(said(Reading::Index)[0].contains("no ancestor on develop"));
        write("crates/atomos-a/src/lib.rs", "pub fn f() {}\n");
        write("shared/x.rs", "pub fn g() {}\n");
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "main"]);
        assert!(said(Reading::Index)[0].contains("no ancestor on develop"));
        git(root, &["branch", "develop"]);
        assert!(said(Reading::Index)[0].contains("the tree is clean"));
        assert!(said(Reading::WorkingTree)[0].contains("the tree is clean"));
        // No #[path] in any file yet: Git's search finds none.
        write("crates/atomos-a/src/lib.rs", "pub fn g() {}\n");
        assert_eq!(said(Reading::WorkingTree), ["atomos-a"]);
        assert!(said(Reading::Index)[0].contains("the tree is clean"));
        git(root, &["add", "."]);
        assert_eq!(said(Reading::Index), ["atomos-a"]);
        // A package whose #[path] climbs to a file of no package, on
        // develop; the file changed alone.
        write(
            "crates/atomos-c/src/lib.rs",
            "#[path = \"../../../shared/x.rs\"]\nmod x;\n",
        );
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "block"]);
        git(root, &["branch", "-f", "develop"]);
        write("shared/x.rs", "pub fn h() {}\n");
        write("crates/atomos-b/src/lib.rs", "pub fn f() {}\n");
        assert_eq!(said(Reading::WorkingTree), ["atomos-b", "atomos-c"]);
        let unfollowed = Reads {
            follows_paths: false,
            ..READS
        };
        assert_eq!(
            names(&super::judged(
                root,
                &packages(),
                &unfollowed,
                Reading::WorkingTree
            )),
            ["atomos-b"]
        );
    }

    /// Verifies: REQ-CI-499 (a `#[path]` out of a package). Technique:
    /// boundary, over values that stay, climb, climb above the root and
    /// start at `/`. Oracle: specification -- the file a module's path
    /// names, from its file's directory or its module's own.
    #[test]
    fn a_path_reaches_from_its_file_s_directory_or_its_module_s() {
        assert_eq!(
            reached("crates/x/src/lib.rs", "../../y/a.rs"),
            ["crates/y/a.rs"]
        );
        assert_eq!(
            reached("crates/x/src/net.rs", "../z.rs"),
            ["crates/x/z.rs", "crates/x/src/z.rs"]
        );
        assert_eq!(reached("build.rs", "x/../y.rs"), ["y.rs", "build/y.rs"]);
        assert_eq!(normal("a", "../../b"), None);
        assert_eq!(normal("a", "/etc/b"), None);
        assert_eq!(normal("a/b", "./../c"), Some("a/c".to_owned()));
        assert_eq!(
            reaches(b"crates/x/src/lib.rs\0path = \"../y.rs\"\ncrates/x/src/lib.rs\0path = \"y.rs\"\nno match\n"),
            [("crates/x/src/lib.rs".to_owned(), "../y.rs".to_owned())]
        );
    }
}
