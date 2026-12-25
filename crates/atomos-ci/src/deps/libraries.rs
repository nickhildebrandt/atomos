// SPDX-License-Identifier: Apache-2.0

//! Every C library a program links is a row (D-20261223-2358, decision
//! 0039): `ci/c-libraries.tsv`, one row a library, read by [`Libraries`]
//! alone.
//!
//! A row says the library by the name the link editor is handed (`-l`), how
//! it is linked -- shared, or static where it is no library anything else
//! carries but a crate's own code -- the crates that bring it, its provider
//! (`debian:<package>`, `recipe:<name>`, or `crate` for a crate's own code),
//! the soname it yields, and the decision that lets it. A `-sys` crate whose
//! build script links nothing, its features as the graph resolves them, is
//! a row too, linked `none`: the row that says so, and the job that holds
//! it to it. Two jobs hold the workspace to it:
//!
//! - the deps stage's graph ([`unlisted`], C-LINK-1, class P), from what
//!   Cargo resolved and with nothing compiled: every `-sys` crate with a
//!   build script is a crate of a row, and every crate a row names is in
//!   the graph;
//! - the clippy stage's `links` ([`run`], C-LINK-2, class P), from what
//!   every build script of the workspace's graph told Cargo as it ran:
//!   every library one links (`cargo:rustc-link-lib=`) is a row's and
//!   linked as its row says -- a static link only where the row is a
//!   crate's own code, and a library named without its kind or as a
//!   `dylib`, which the link editor takes from the first directory that
//!   has it, taken there as a shared object, never an archive -- and a
//!   crate whose row says it links nothing links nothing.
//!
//! The libraries a crate's code names by `#[link]` link where the program
//! is linked, and no build script says them: their rows stand for the
//! programs' own (the block 03-linkedshipped, until its requirement
//! lands), each program's shared objects held on the release's bytes,
//! whose sonames these rows give.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::metadata::Metadata;
use crate::process::Program;
use crate::run::Outcome;

/// Where the table is.
pub const PATH: &str = "ci/c-libraries.tsv";

/// How a library is linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// As a shared object, which every program that needs it shares.
    Shared,
    /// Into the program: a crate's own code, which nothing else carries.
    Static,
    /// Not at all: a `-sys` crate whose build script, its features as the
    /// graph resolves them, links nothing.
    Nothing,
}

/// Who provides a library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provider {
    /// A Debian package, its `-dev` package by name.
    Debian(String),
    /// A recipe of the base, by its name.
    Recipe(String),
    /// The crate that links it, of its own code.
    Crate,
    /// None: the row's crates link nothing.
    Nobody,
}

/// One row: one library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    /// The name the link editor is handed (`-l<name>`); `-` for a row of
    /// crates that link nothing.
    pub name: String,
    /// How it is linked.
    pub linked: Linked,
    /// The crates that bring it: the binding of its own, or the one whose
    /// build script links it among the libraries of another.
    pub crates: Vec<String>,
    /// Who provides it.
    pub provider: Provider,
    /// The soname it yields, for a shared one.
    pub soname: Option<String>,
    /// The decision that lets it be.
    pub decision: String,
    /// Why.
    pub why: String,
}

/// Every row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Libraries(pub Vec<Library>);

/// Why the table does not read: its line, counted from one, and what is
/// wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{PATH}, line {line}, {why}")]
pub struct Unread {
    /// The line.
    pub line: usize,
    /// What is wrong with it.
    pub why: String,
}

impl Libraries {
    /// The rows of `text`: comment lines (`#`) and empty ones passed by,
    /// every other a row of seven columns, a tab between each -- the
    /// library's name, `shared`, `static` or `none`, its crates separated
    /// by commas, its provider (`debian:<package>`, `recipe:<name>`,
    /// `crate`, `-`), its soname or `-`, the decision and why. A shared
    /// library is a package's or a recipe's and yields a soname; a static
    /// one is a crate's own code and yields none (D-20261223-2358: no
    /// library linked statically that another part carries too); a row of
    /// crates that link nothing is named `-`, of no provider and no soname.
    /// A library has one row.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the first line that is no row.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let mut rows: Vec<Library> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let wrong = |why: &str| Unread {
                line: index + 1,
                why: why.to_owned(),
            };
            let columns: Vec<&str> = line.split('\t').collect();
            let [name, linked, crates, provider, soname, decision, why] = columns[..] else {
                return Err(wrong(&format!(
                    "has {} column(s), and a row has seven: library, linked, crates, \
                     provider, soname, decision and why",
                    columns.len()
                )));
            };
            if columns
                .iter()
                .any(|column| column.is_empty() || column.trim() != *column)
            {
                return Err(wrong(
                    "has an empty column, or blanks around one: each says its part",
                ));
            }
            if name != "-" && (name.contains(['/', ':', '=']) || name.starts_with("lib")) {
                return Err(wrong(
                    "names no library as the link editor is handed it: its name without `lib`, \
                     a path or a kind",
                ));
            }
            let crates: Vec<String> = crates.split(',').map(str::to_owned).collect();
            if crates.iter().any(String::is_empty) {
                return Err(wrong("names an empty crate among its crates"));
            }
            let provider = match provider.split_once(':') {
                None if provider == "crate" => Provider::Crate,
                None if provider == "-" => Provider::Nobody,
                Some(("debian", package)) if !package.is_empty() => {
                    Provider::Debian(package.to_owned())
                }
                Some(("recipe", recipe)) if !recipe.is_empty() => {
                    Provider::Recipe(recipe.to_owned())
                }
                _ => {
                    return Err(wrong(
                        "names no provider: debian:<package>, recipe:<name>, crate or -",
                    ));
                }
            };
            let soname = (soname != "-").then(|| soname.to_owned());
            let linked = match (linked, &provider, &soname) {
                ("shared", Provider::Debian(_) | Provider::Recipe(_), Some(soname))
                    if soname.starts_with("lib") && soname.contains(".so") =>
                {
                    Linked::Shared
                }
                ("static", Provider::Crate, None) if name != "-" => Linked::Static,
                ("none", Provider::Nobody, None) if name == "-" => Linked::Nothing,
                ("shared" | "static", ..) => {
                    return Err(wrong(
                        "is neither a shared library of a package or a recipe with its \
                         soname, nor a crate's own code linked statically with none: no \
                         library another part carries is linked statically \
                         (D-20261223-2358)",
                    ));
                }
                ("none", ..) => {
                    return Err(wrong(
                        "links nothing, and says a library, a provider or a soname: each is -",
                    ));
                }
                _ => return Err(wrong("is linked neither shared, nor static, nor none")),
            };
            if linked != Linked::Nothing && rows.iter().any(|row| row.name == name) {
                return Err(wrong("names a library a row above it names"));
            }
            rows.push(Library {
                name: name.to_owned(),
                linked,
                crates,
                provider,
                soname,
                decision: decision.to_owned(),
                why: why.to_owned(),
            });
        }
        Ok(Self(rows))
    }

    /// The row of the library `name`.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<&Library> {
        self.0
            .iter()
            .find(|row| row.linked != Linked::Nothing && row.name == name)
    }

    /// Whether a row says the crate `package` links nothing.
    fn links_nothing(&self, package: &str) -> bool {
        self.0.iter().any(|row| {
            row.linked == Linked::Nothing && row.crates.iter().any(|name| name == package)
        })
    }
}

/// What the graph `workspace` holds that the table does not, and what the
/// table names that the graph does not hold, each a finding: a `-sys`
/// crate with a build script -- Cargo's convention for a crate that links
/// a native library (the Cargo book, "`*-sys` packages") -- that no row
/// names among its crates, and a crate a row names that no package of the
/// graph is.
#[must_use]
pub fn unlisted(libraries: &Libraries, workspace: &Metadata) -> Vec<String> {
    let resolved: BTreeSet<&str> = workspace
        .resolve
        .nodes
        .iter()
        .filter_map(|node| workspace.package(&node.id))
        .map(|package| package.name.as_str())
        .collect();
    let listed: BTreeSet<&str> = libraries
        .0
        .iter()
        .flat_map(|row| row.crates.iter().map(String::as_str))
        .collect();
    let mut found: Vec<String> = workspace
        .resolve
        .nodes
        .iter()
        .filter_map(|node| workspace.package(&node.id))
        .filter(|package| {
            package.name.ends_with("-sys")
                && package
                    .targets
                    .iter()
                    .any(|target| target.kind.iter().any(|kind| kind == "custom-build"))
                && !listed.contains(package.name.as_str())
        })
        .map(|package| {
            format!(
                "{}, a -sys crate with a build script, is the crate of no row of {PATH}: \
                 name the library it links -- its provider, the soname it yields, the decision \
                 -- or take the crate out (D-20261223-2358, decision 0039)",
                package.name
            )
        })
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    for row in &libraries.0 {
        for name in &row.crates {
            if !resolved.contains(name.as_str()) {
                found.push(format!(
                    "{PATH} names {name} among the crates of {}, and no package of the graph is \
                     {name}: name the crates that bring it, or take the row out",
                    row.name
                ));
            }
        }
    }
    found
}

/// What a build script told Cargo as it ran: its package and each library
/// it links, as `cargo:rustc-link-lib=` said it, and each directory it adds
/// to the link editor's search (`cargo:rustc-link-search=`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executed {
    /// Its package, by Cargo's ID.
    pub package: String,
    /// Each library, as said: `[KIND[:MODIFIERS]=]NAME[:RENAME]`.
    pub libraries: Vec<String>,
    /// Each directory, as said: `[KIND=]PATH`.
    pub paths: Vec<String>,
}

/// The build scripts' messages among `messages`, Cargo's JSON lines
/// (`--message-format=json`): every `build-script-executed`, in order. A
/// line that is no JSON object -- what a build script printed itself -- is
/// passed by.
#[must_use]
pub fn executed(messages: &[u8]) -> Vec<Executed> {
    #[derive(serde::Deserialize)]
    struct Message {
        reason: String,
        #[serde(default)]
        package_id: String,
        #[serde(default)]
        linked_libs: Vec<String>,
        #[serde(default)]
        linked_paths: Vec<String>,
    }
    messages
        .split(|byte| *byte == b'\n')
        .filter_map(|line| serde_json::from_slice::<Message>(line).ok())
        .filter(|message| message.reason == "build-script-executed")
        .map(|message| Executed {
            package: message.package_id,
            libraries: message.linked_libs,
            paths: message.linked_paths,
        })
        .collect()
}

/// A library as a build script's instruction says it: its kind -- `static`, `dylib`,
/// `framework`, or none, which leaves it to the link editor -- whether it
/// is named as its file is (`+verbatim`), and its name.
struct Instruction<'a> {
    kind: Option<&'a str>,
    verbatim: bool,
    name: &'a str,
}

/// `said`, as Cargo reads the instruction `cargo:rustc-link-lib=`:
/// `[KIND[:MODIFIERS]=]NAME[:RENAME]`, the library linked -- `RENAME`
/// where it is said, the name a crate's `#[link]` used then standing for it
/// (rustc's `-l`).
fn instruction(said: &str) -> Instruction<'_> {
    let (kind, name) = match said.split_once('=') {
        Some((kind, name)) => (Some(kind), name),
        None => (None, said),
    };
    let (kind, modifiers) = match kind.map(|kind| kind.split_once(':')) {
        Some(Some((kind, modifiers))) => (Some(kind), modifiers),
        Some(None) => (kind, ""),
        None => (None, ""),
    };
    // The name it is linked by: a rename's, which takes the place of the
    // name a crate's code says.
    let name = name.split_once(':').map_or(name, |(_, renamed)| renamed);
    Instruction {
        kind,
        verbatim: modifiers.split(',').any(|modifier| modifier == "+verbatim"),
        name,
    }
}

/// The name of the package Cargo's ID `id` names: a package ID
/// specification, `<source>#<name>@<version>`, or `<source>#<version>`
/// where the name is the last part of the source's path (the Cargo book,
/// "Package ID specifications").
fn package_named(id: &str) -> &str {
    let (source, fragment) = id.rsplit_once('#').unwrap_or(("", id));
    match fragment.split_once('@') {
        Some((name, _)) => name,
        None if fragment.starts_with(|first: char| first.is_ascii_digit()) => {
            source.rsplit('/').next().unwrap_or(fragment)
        }
        None => fragment,
    }
}

/// Where the link editor finds a library it is handed by name: the first of
/// `directories` holding a shared object of the name (`lib<name>.so`), or
/// an archive (`lib<name>.a`), the shared object first in each, as GNU ld
/// and LLD search under `-Bdynamic`; `exists` says whether a file is there.
#[must_use]
pub fn found(
    name: &str,
    verbatim: bool,
    directories: &[PathBuf],
    exists: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let files = if verbatim {
        vec![name.to_owned()]
    } else {
        vec![format!("lib{name}.so"), format!("lib{name}.a")]
    };
    directories.iter().find_map(|directory| {
        files
            .iter()
            .map(|file| directory.join(file))
            .find(|path| exists(path))
    })
}

/// What `scripts` link that the table does not let, each a finding: a
/// library no row names, one linked statically whose row is shared or
/// linked shared whose row is static, one named without its kind or as a
/// `dylib` that the link editor would take from an archive -- rustc hands
/// both to it under `-Bdynamic`, which takes the first directory's file of
/// either kind -- and one a crate links whose row says it links nothing.
/// The directories searched are the build script's own, then every other
/// build script's (each on the command line of a program that depends on
/// it), then `searched`, the link editor's; `exists` says whether a file
/// is there.
#[must_use]
pub fn unlet(
    libraries: &Libraries,
    scripts: &[Executed],
    searched: &[PathBuf],
    exists: &dyn Fn(&Path) -> bool,
) -> Vec<String> {
    let native = |script: &Executed| -> Vec<PathBuf> {
        script
            .paths
            .iter()
            .filter_map(|path| match path.split_once('=') {
                Some(("native" | "all", path)) => Some(PathBuf::from(path)),
                Some(_) => None,
                None => Some(PathBuf::from(path)),
            })
            .collect()
    };
    let mut found_all = BTreeSet::new();
    for script in scripts {
        let package = package_named(&script.package);
        if libraries.links_nothing(package) && !script.libraries.is_empty() {
            found_all.insert(format!(
                "{package}'s build script links {}, and its row in {PATH} says it links \
                 nothing: make its row the library's -- its provider, the soname it yields, \
                 the decision (D-20261223-2358)",
                script.libraries.join(", ")
            ));
            continue;
        }
        let mut own = native(script);
        for other in scripts {
            for path in native(other) {
                if !own.contains(&path) {
                    own.push(path);
                }
            }
        }
        own.extend(searched.iter().cloned());
        for library in &script.libraries {
            let Instruction {
                kind,
                verbatim,
                name,
            } = instruction(library);
            let Some(row) = libraries.named(name) else {
                found_all.insert(format!(
                    "{package}'s build script links {name} ({library}), which no row of {PATH} \
                     names: add its row -- its provider, the soname it yields, the decision -- \
                     or link a library a row names (D-20261223-2358)"
                ));
                continue;
            };
            let taken = match kind {
                Some("static") => Linked::Static,
                // The link editor's to choose: the first directory with
                // either file decides, an archive making it static.
                None | Some("dylib") => match found(name, verbatim, &own, exists) {
                    Some(path) if path.extension().is_some_and(|extension| extension == "a") => {
                        Linked::Static
                    }
                    _ => Linked::Shared,
                },
                Some(_) => Linked::Shared,
            };
            if taken != row.linked {
                found_all.insert(if taken == Linked::Static {
                    format!(
                        "{package}'s build script links {name} statically ({library}), and its \
                         row in {PATH} is a shared library: the -sys crate compiled a copy of \
                         its own, or found an archive -- install its provider's shared object \
                         and let pkg-config find it (D-20261223-2358, decision 0039)"
                    )
                } else {
                    format!(
                        "{package}'s build script links {name} as a shared object ({library}), \
                         and its row in {PATH} says it is linked statically: make the row say \
                         what is linked"
                    )
                });
            }
        }
    }
    found_all.into_iter().collect()
}

/// How long the build scripts may take to run, every crate checked: about
/// two minutes from nothing on a build VM (2026-12-25), far less built.
const CHECKING: Duration = Duration::from_secs(3600);

/// The link editor's directories as the C compiler hands them to it
/// (`cc -print-search-dirs`), in its order: the directories of the line
/// `libraries: =`.
#[must_use]
pub fn searched(printed: &str) -> Vec<PathBuf> {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("libraries: ="))
        .map_or_else(Vec::new, |directories| {
            directories
                .split(':')
                .filter(|directory| !directory.is_empty())
                .map(PathBuf::from)
                .collect()
        })
}

/// The clippy stage's `links` job over the repository at `root`: every
/// build script of the workspace's graph, every feature on, run by `cargo
/// check` -- in the stage's own target directory, which clippy's run
/// shares -- and what each linked held to the table; what it found written
/// to `log`. Rust is linked by the C compiler (`cc`), and so the link
/// editor searches the directories it hands it.
#[must_use]
pub fn run(root: &Path, log: File, stop: &Arc<AtomicBool>) -> Outcome {
    let (lines, outcome) = judged(
        root,
        &Program::cargo().until(Arc::clone(stop)),
        &Program::new("cc"),
    );
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out, `cargo` and `cc` the
/// programs it asks.
fn judged(root: &Path, cargo: &Program, cc: &Program) -> (Vec<String>, Outcome) {
    let failed = |why: String| (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
    let table = match crate::repository::index(root, &[PATH]) {
        Ok(tree) => tree,
        Err(error) => {
            return failed(format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let Some(text) = table.file(PATH) else {
        return failed(format!("{PATH} is not in the index"));
    };
    let libraries = match Libraries::read(&String::from_utf8_lossy(text)) {
        Ok(libraries) => libraries,
        Err(unread) => return failed(unread.to_string()),
    };
    let checked = cargo
        .clone()
        .args([
            "check",
            "--locked",
            "--offline",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--message-format=json",
        ])
        .current_dir(root)
        .output(CHECKING);
    let messages = match checked {
        Ok(said) if said.exit.success() => said.output,
        Ok(said) => {
            let errors = String::from_utf8_lossy(&said.errors);
            return failed(format!(
                "cargo check could not run every build script: {}",
                errors
                    .lines()
                    .rev()
                    .find(|line| line.starts_with("error"))
                    .unwrap_or("it said no error")
            ));
        }
        Err(error) => {
            return failed(format!(
                "cargo check could not be run: {}",
                atomos_error::said(&error)
            ));
        }
    };
    let printed = match cc
        .clone()
        .arg("-print-search-dirs")
        .output(Duration::from_secs(60))
    {
        Ok(said) if said.exit.success() => String::from_utf8_lossy(&said.output).into_owned(),
        Ok(_) | Err(_) => {
            return failed(
                "cc -print-search-dirs did not say the link editor's directories".to_owned(),
            );
        }
    };
    let scripts = executed(&messages);
    let found = unlet(&libraries, &scripts, &searched(&printed), &|path| {
        path.exists()
    });
    if found.is_empty() {
        let linked: BTreeSet<&str> = scripts
            .iter()
            .flat_map(|script| {
                script
                    .libraries
                    .iter()
                    .map(|library| instruction(library).name)
            })
            .collect();
        return (
            vec![format!(
                "        {} build script(s) ran, linking {} librar(ies), each a row of {PATH} and \
                 linked as its row says",
                scripts.len(),
                linked.len()
            )],
            Outcome::Passed,
        );
    }
    let why = format!(
        "{} finding(s) of the C libraries the build scripts link",
        found.len()
    );
    (
        found
            .into_iter()
            .map(|line| format!("  FAIL  {line}"))
            .collect(),
        Outcome::Failed(why),
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{
        Executed, Libraries, Linked, Provider, executed, found, searched, unlet, unlisted,
    };

    /// A row of the table, its columns separated by tabs.
    fn row(columns: &[&str]) -> String {
        columns.join("\t")
    }

    const ZSTD: [&str; 7] = [
        "zstd",
        "shared",
        "zstd-sys",
        "debian:libzstd-dev",
        "libzstd.so.1",
        "0039",
        "why",
    ];

    const PSM: [&str; 7] = ["psm_s", "static", "psm", "crate", "-", "D-1", "its own"];

    const BZ2: [&str; 7] = [
        "bz2",
        "shared",
        "bzip2-sys",
        "debian:libbz2-dev",
        "libbz2.so.1.0",
        "0114",
        "why",
    ];

    const WAYLAND: [&str; 7] = ["-", "none", "wayland-sys", "-", "-", "0112", "nothing"];

    /// Verifies: REQ-CI-793. Technique: syntax -- each column in its forms,
    /// and each way a line is no row. Oracle: specification, the table's
    /// header.
    #[test]
    fn the_table_reads_rows_of_seven_columns_and_refuses_each_other_line() {
        let read = Libraries::read(&format!(
            "# kind: data\n\n{}\n{}\n{}\n{}\n{}\n",
            row(&ZSTD),
            row(&PSM),
            row(&WAYLAND),
            row(&["-", "none", "other-sys", "-", "-", "0112", "nothing either"]),
            row(&[
                "z",
                "shared",
                "a,b",
                "recipe:zlib-rs",
                "libz.so.1",
                "0300",
                "w"
            ])
        ))
        .expect("five rows");
        assert_eq!(read.0.len(), 5);
        assert_eq!(
            (read.0[2].linked, &read.0[2].provider, &read.0[2].soname),
            (Linked::Nothing, &Provider::Nobody, &None)
        );
        // A row of crates that link nothing is no library's.
        assert_eq!(read.named("-"), None);
        assert!(read.links_nothing("other-sys"));
        assert!(!read.links_nothing("zstd-sys"));
        assert_eq!(read.0[0].linked, Linked::Shared);
        assert_eq!(
            read.0[0].provider,
            Provider::Debian("libzstd-dev".to_owned())
        );
        assert_eq!(read.0[0].soname.as_deref(), Some("libzstd.so.1"));
        assert_eq!(
            (read.0[1].linked, &read.0[1].provider),
            (Linked::Static, &Provider::Crate)
        );
        assert_eq!(read.0[1].soname, None);
        assert_eq!(read.0[4].crates, ["a", "b"]);
        assert_eq!(read.0[4].provider, Provider::Recipe("zlib-rs".to_owned()));
        assert_eq!(
            read.named("psm_s").map(|row| row.decision.as_str()),
            Some("D-1")
        );
        for (index, bad, why) in [
            (0, "libzstd", "names no library"),
            (0, "static=zstd", "names no library"),
            (1, "dynamic", "neither shared, nor static, nor none"),
            (1, "none", "links nothing, and says a library"),
            (1, "static", "nor a crate's own code"),
            (2, "a,", "an empty crate"),
            (3, "debian:", "names no provider"),
            (3, "crate", "nor a crate's own code"),
            (4, "-", "nor a crate's own code"),
            (4, "zstd.so", "nor a crate's own code"),
            (5, "", "an empty column"),
            (6, "why ", "blanks around one"),
        ] {
            let mut columns = ZSTD;
            columns[index] = bad;
            let refused = Libraries::read(&row(&columns)).expect_err(bad);
            assert_eq!(refused.line, 1, "{bad}");
            assert!(
                atomos_error::said(&refused).contains(why),
                "{bad}: {}",
                atomos_error::said(&refused)
            );
        }
        let mut shared_own = PSM;
        shared_own[1] = "shared";
        assert!(
            Libraries::read(&row(&shared_own)).is_err(),
            "a crate's own code shared"
        );
        // A row of nothing says nothing else, and a library is named.
        for (index, bad) in [(3, "crate"), (4, "libz.so.1")] {
            let mut columns = WAYLAND;
            columns[index] = bad;
            let refused = Libraries::read(&row(&columns)).expect_err(bad);
            assert!(
                atomos_error::said(&refused).contains("links nothing, and says"),
                "{bad}: {}",
                atomos_error::said(&refused)
            );
        }
        let mut unnamed = PSM;
        unnamed[0] = "-";
        let refused = Libraries::read(&row(&unnamed)).expect_err("a static row of no library");
        assert!(
            atomos_error::said(&refused).contains("nor a crate's own code"),
            "{}",
            atomos_error::said(&refused)
        );
        let short = Libraries::read(&row(&ZSTD[..6])).expect_err("six columns");
        assert!(
            atomos_error::said(&short).contains("has 6 column(s)"),
            "{}",
            atomos_error::said(&short)
        );
        let twice =
            Libraries::read(&format!("{}\n{}\n", row(&ZSTD), row(&ZSTD))).expect_err("twice");
        assert_eq!(twice.line, 2);
    }

    /// The table of `rows`.
    fn table(rows: &[[&str; 7]]) -> Libraries {
        let text: Vec<String> = rows.iter().map(|columns| row(columns)).collect();
        Libraries::read(&text.join("\n")).expect("rows")
    }

    /// A graph of `packages`, each its name and whether it has a build
    /// script, every one resolved.
    fn graph(packages: &[(&str, bool)]) -> super::Metadata {
        let listed: Vec<String> = packages
            .iter()
            .map(|(name, built)| {
                let targets = if *built {
                    "[{\"name\":\"build-script-build\",\"kind\":[\"custom-build\"],\"src_path\":\"/b\"},{\"name\":\"x\",\"kind\":[\"lib\"],\"src_path\":\"/l\"}]"
                } else {
                    "[{\"name\":\"x\",\"kind\":[\"lib\"],\"src_path\":\"/l\"}]"
                };
                format!(
                    "{{\"id\":\"{name}\",\"name\":\"{name}\",\"version\":\"1.0.0\",\"source\":null,\"manifest_path\":\"/{name}\",\"targets\":{targets}}}"
                )
            })
            .collect();
        let nodes: Vec<String> = packages
            .iter()
            .map(|(name, _)| format!("{{\"id\":\"{name}\"}}"))
            .collect();
        super::super::metadata::read(
            format!(
                "{{\"packages\":[{}],\"workspace_members\":[],\"resolve\":{{\"nodes\":[{}]}}}}",
                listed.join(","),
                nodes.join(",")
            )
            .as_bytes(),
        )
        .expect("its form")
    }

    /// Verifies: REQ-CI-793. Technique: partition -- a -sys crate with a
    /// build script and a row, one without (libsqlite3-sys, the breaker of
    /// linkaudit section 6), a -sys crate with no build script
    /// (linux-raw-sys), a crate with a build script that is no -sys crate,
    /// and a row naming a crate the graph does not hold. Oracle:
    /// specification, the Cargo book's convention for -sys crates.
    #[test]
    fn every_sys_crate_with_a_build_script_is_a_row_and_every_row_s_crate_is_in_the_graph() {
        let held = graph(&[
            ("zstd-sys", true),
            ("linux-raw-sys", false),
            ("prettyplease", true),
            ("psm", true),
            ("wayland-sys", true),
        ]);
        assert_eq!(
            unlisted(&table(&[ZSTD, PSM, WAYLAND]), &held),
            Vec::<String>::new()
        );
        let sqlite = graph(&[("zstd-sys", true), ("libsqlite3-sys", true), ("psm", true)]);
        let found = unlisted(&table(&[ZSTD, PSM]), &sqlite);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(
                "libsqlite3-sys, a -sys crate with a build script, is the crate of no row"
            ),
            "{found:?}"
        );
        let gone = unlisted(&table(&[ZSTD, PSM]), &graph(&[("zstd-sys", true)]));
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert!(
            gone[0].contains("names psm among the crates of psm_s"),
            "{gone:?}"
        );
    }

    /// A build script's message: `package` linked `libraries`, searching
    /// `paths`.
    fn script(package: &str, libraries: &[&str], paths: &[&str]) -> Executed {
        Executed {
            package: format!("registry+https://example#{package}@1.0.0"),
            libraries: libraries.iter().map(|each| (*each).to_owned()).collect(),
            paths: paths.iter().map(|each| (*each).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-CI-794. Technique: partition by kind -- static, dylib,
    /// none found shared, none found as an archive first, verbatim, a
    /// rename, and a library with no row -- against shared and static
    /// rows. Oracle: specification, Cargo's `rustc-link-lib` syntax and the
    /// link editor's search under `-Bdynamic` (GNU ld's manual, `-l`).
    /// What [`unlet`] finds of `scripts` against the rows of zstd, psm's
    /// own code, bz2 and wayland-sys's nothing, the link editor searching
    /// `/usr/lib`, where the files are: psm's archive in `/own`, zstd's
    /// shared object and archive in `/usr/lib` and its archive alone in
    /// `/vendored`, bz2's shared object.
    fn judged(scripts: &[Executed]) -> Vec<String> {
        let files: Vec<PathBuf> = [
            "/own/libpsm_s.a",
            "/usr/lib/libzstd.so",
            "/vendored/libzstd.a",
            "/usr/lib/libzstd.a",
            "/usr/lib/libbz2.so",
            "/usr/lib/libzstd.so.1",
        ]
        .map(PathBuf::from)
        .to_vec();
        let exists = |path: &Path| files.iter().any(|file| file == path);
        unlet(
            &table(&[ZSTD, PSM, BZ2, WAYLAND]),
            scripts,
            &[PathBuf::from("/usr/lib")],
            &exists,
        )
    }

    #[test]
    fn every_library_a_build_script_links_is_a_row_linked_as_its_row_says() {
        // What the workspace's build scripts link today: none found.
        assert_eq!(
            judged(&[
                script("zstd-sys", &["zstd"], &["native=/usr/lib"]),
                script("psm", &["static=psm_s"], &["native=/own"]),
                script("bzip2-sys", &["bz2"], &["native=/usr/lib"]),
                script("wayland-sys", &[], &[]),
                script(
                    "other",
                    &[
                        "dylib=zstd",
                        "static:+whole-archive=psm",
                        "dylib:+verbatim=zstd"
                    ],
                    &[]
                ),
            ]),
            [
                "other's build script links psm (static:+whole-archive=psm), which no row \
              of ci/c-libraries.tsv names: add its row -- its provider, the soname it \
              yields, the decision -- or link a library a row names (D-20261223-2358)"
            ]
        );
        // A rename links the library it names last, in place of the first.
        assert_eq!(
            judged(&[script("renamed", &["static=psm:psm_s"], &["native=/own"])]),
            Vec::<String>::new()
        );
        // The breaker of linkaudit section 6: a static link of a shared row.
        let bundled = judged(&[script("bzip2-sys", &["static=bz2"], &[])]);
        assert_eq!(bundled.len(), 1, "{bundled:?}");
        assert!(bundled[0].starts_with("bzip2-sys's build script links bz2 statically"));
        // A crate whose row says it links nothing, linking.
        let linking = judged(&[script("wayland-sys", &["wayland-client"], &[])]);
        assert_eq!(
            linking,
            [
                "wayland-sys's build script links wayland-client, and its row in \
              ci/c-libraries.tsv says it links nothing: make its row the library's -- its \
              provider, the soname it yields, the decision (D-20261223-2358)"
            ]
        );
        // A crate's own code linked shared.
        let shared = judged(&[script("psm", &["dylib=psm_s"], &[])]);
        assert!(
            shared[0].contains("says it is linked statically"),
            "{shared:?}"
        );
        // No row, verbatim or not, once for two scripts.
        let unknown = judged(&[
            script("libsqlite3-sys", &["sqlite3"], &[]),
            script("libsqlite3-sys", &["sqlite3"], &[]),
            script("v", &["dylib:+verbatim=libz.so.1"], &[]),
        ]);
        assert_eq!(unknown.len(), 2, "{unknown:?}");
        assert!(
            unknown[0]
                .starts_with("libsqlite3-sys's build script links sqlite3 (sqlite3), which no row")
        );
        assert!(
            unknown[1].starts_with("v's build script links libz.so.1"),
            "{unknown:?}"
        );
        // A verbatim name is the file's own.
        let searched = [PathBuf::from("/usr/lib")];
        let exists = |path: &Path| path == Path::new("/usr/lib/libzstd.a");
        assert_eq!(
            found("libzstd.a", true, &searched, &exists),
            Some(PathBuf::from("/usr/lib/libzstd.a"))
        );
        assert_eq!(found("absent", false, &searched, &exists), None);
    }

    /// Verifies: REQ-CI-794. Technique: partition of the link editor's
    /// search -- a library unkinded or a `dylib` whose first file found is
    /// an archive, in the script's own directory or another script's; a
    /// directory of another kind; a framework. Oracle: specification, GNU
    /// ld's manual (`-l`, `-Bdynamic`) and rustc's `-l` and `-L` kinds.
    #[test]
    fn a_library_the_link_editor_finds_as_an_archive_first_is_linked_statically() {
        // No kind said, and the first directory holding either file has
        // the archive: the link editor links it statically.
        let archive = judged(&[script("zstd-sys", &["zstd"], &["native=/vendored"])]);
        assert_eq!(archive.len(), 1, "{archive:?}");
        assert!(
            archive[0].contains("links zstd statically (zstd)"),
            "{archive:?}"
        );
        // A dylib the same, and another build script's directory, which
        // comes before the link editor's own, searched too.
        let elsewhere = judged(&[
            script("vendoring", &[], &["/vendored"]),
            script("zstd-sys", &["dylib=zstd"], &[]),
        ]);
        assert_eq!(elsewhere.len(), 1, "{elsewhere:?}");
        assert!(
            elsewhere[0].contains("links zstd statically (dylib=zstd)"),
            "{elsewhere:?}"
        );
        // A directory of another kind -- a crate's, a dependency's -- is no
        // place the link editor looks for a native library.
        assert_eq!(
            judged(&[script("zstd-sys", &["zstd"], &["dependency=/vendored"])]),
            Vec::<String>::new()
        );
        // A framework is no archive's.
        assert_eq!(
            judged(&[script(
                "zstd-sys",
                &["framework=zstd"],
                &["native=/vendored"]
            )]),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CI-794. Technique: syntax. Oracle: reference -- Cargo's
    /// JSON messages (`--message-format=json`, the `build-script-executed`
    /// reason) and GCC's `-print-search-dirs`, as a build VM printed them
    /// (2026-12-25).
    #[test]
    fn the_build_scripts_messages_and_the_compiler_s_directories_read() {
        let messages = b"{\"reason\":\"compiler-artifact\",\"package_id\":\"a\"}\n\
            not json, a build script's own line\n\
            {\"reason\":\"build-script-executed\",\"package_id\":\"registry+https://github.com/rust-lang/crates.io-index#zstd-sys@2.2.0+zstd.1.6.0\",\"linked_libs\":[\"zstd\"],\"linked_paths\":[\"native=/usr/lib/x86_64-linux-gnu\"],\"cfgs\":[],\"env\":[],\"out_dir\":\"/o\"}\n\
            {\"reason\":\"build-finished\",\"success\":true}\n";
        assert_eq!(
            executed(messages),
            [Executed {
                package: "registry+https://github.com/rust-lang/crates.io-index#zstd-sys@2.2.0+zstd.1.6.0".to_owned(),
                libraries: vec!["zstd".to_owned()],
                paths: vec!["native=/usr/lib/x86_64-linux-gnu".to_owned()],
            }]
        );
        let printed = "install: /usr/lib/gcc/x86_64-linux-gnu/14/\n\
            programs: =/usr/libexec/gcc/x86_64-linux-gnu/14/\n\
            libraries: =/usr/lib/gcc/x86_64-linux-gnu/14/:/lib/x86_64-linux-gnu/::/usr/lib/\n";
        assert_eq!(
            searched(printed),
            [
                "/usr/lib/gcc/x86_64-linux-gnu/14/",
                "/lib/x86_64-linux-gnu/",
                "/usr/lib/"
            ]
            .map(PathBuf::from)
        );
        assert_eq!(searched("nothing"), Vec::<PathBuf>::new());
        for (id, name) in [
            (
                "registry+https://github.com/rust-lang/crates.io-index#zstd-sys@2.2.0",
                "zstd-sys",
            ),
            (
                "path+file:///srv/work/crates/atomos-cli#0.1.0",
                "atomos-cli",
            ),
            ("path+file:///srv/work/crates/x#atomos-y@0.1.0", "atomos-y"),
            ("bare", "bare"),
        ] {
            assert_eq!(super::package_named(id), name, "{id}");
        }
    }

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// A stand-in at `path` that prints `output` and `errors` and exits by
    /// `status`, when asked with `arguments`, and exits 9 when asked
    /// otherwise.
    fn stand_in(path: &Path, arguments: &str, output: &str, errors: &str, status: i32) {
        let directory = path.parent().expect("a directory");
        let name = path.file_name().expect("a name").to_string_lossy();
        let said = directory.join(format!("{name}.output"));
        std::fs::write(&said, output).expect("written");
        atomos_testkit::executable::write(
            path,
            format!(
                "#!/bin/sh\n[ \"$*\" = '{arguments}' ] || exit 9\ncat '{}'\necho '{errors}' >&2\nexit {status}\n",
                said.display()
            ),
            0o755,
        );
    }

    const CHECK: &str =
        "check --locked --offline --workspace --all-targets --all-features --message-format=json";

    /// Verifies: REQ-CI-794. Technique: partition over what the job asks --
    /// the index (none, no table, a table that is no rows), cargo (not
    /// there, failing, passing with a library of a row and with one linked
    /// statically) and the C compiler (failing, passing). Oracle:
    /// specification -- the job passes only where every build script ran
    /// and each library is its row's, and says why it fails otherwise.
    #[test]
    fn the_links_job_judges_what_cargo_s_build_scripts_said_and_fails_saying_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir(&root).expect("made");
        let cargo = directory.path().join("cargo");
        let cc = directory.path().join("cc");
        let judged = || {
            super::judged(
                &root,
                &crate::process::Program::new(&cargo),
                &crate::process::Program::new(&cc),
            )
        };
        let failure = || judged().1.failure().unwrap_or_default();
        // No repository: the index is not read, and nothing is asked.
        let log = std::fs::File::create(directory.path().join("log")).expect("made");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        assert!(
            super::run(&root, log, &stop)
                .failure()
                .unwrap_or_default()
                .starts_with("the index could not be read: "),
        );
        git(&root, &["init", "-q"]);
        assert_eq!(failure(), "ci/c-libraries.tsv is not in the index");
        std::fs::create_dir(root.join("ci")).expect("made");
        std::fs::write(root.join(super::PATH), "zstd\tshared\n").expect("written");
        git(&root, &["add", super::PATH]);
        assert_eq!(
            failure(),
            "ci/c-libraries.tsv, line 1, has 2 column(s), and a row has seven: library, linked, \
             crates, provider, soname, decision and why"
        );
        std::fs::write(root.join(super::PATH), format!("{}\n", row(&ZSTD))).expect("written");
        git(&root, &["add", super::PATH]);
        assert!(
            failure().starts_with("cargo check could not be run: "),
            "{}",
            failure()
        );
        stand_in(&cargo, CHECK, "", "error: a build script failed", 101);
        assert_eq!(
            failure(),
            "cargo check could not run every build script: error: a build script failed"
        );
        let message = |library: &str| {
            format!(
                "{{\"reason\":\"build-script-executed\",\"package_id\":\"zstd-sys@1.0.0\",\"linked_libs\":[\"{library}\"],\"linked_paths\":[]}}\n"
            )
        };
        stand_in(&cargo, CHECK, &message("zstd"), "", 0);
        assert_eq!(
            failure(),
            "cc -print-search-dirs did not say the link editor's directories"
        );
        stand_in(&cc, "-print-search-dirs", "libraries: =/nowhere/\n", "", 0);
        assert_eq!(
            judged(),
            (
                vec![
                    "        1 build script(s) ran, linking 1 librar(ies), each a row of \
                     ci/c-libraries.tsv and linked as its row says"
                        .to_owned()
                ],
                crate::run::Outcome::Passed
            )
        );
        stand_in(&cargo, CHECK, &message("static=zstd"), "", 0);
        let (lines, outcome) = judged();
        assert_eq!(
            outcome.failure().as_deref(),
            Some("1 finding(s) of the C libraries the build scripts link")
        );
        assert!(
            lines[0].starts_with("  FAIL  zstd-sys's build script links zstd statically"),
            "{lines:?}"
        );
    }
}
