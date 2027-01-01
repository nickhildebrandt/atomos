// SPDX-License-Identifier: Apache-2.0

//! The workspace's manifests, read as TOML from the tree a commit holds:
//! the table of crates (§5), every dependency from the workspace and the
//! fuzz targets' lock at the workspace's versions (§5d rule 1), a member
//! manifest's shape -- a program it builds answering `--version` with the
//! others -- (§5d rule 2), and every crate named for atomos
//! (C-WORKSPACE-1); and the reading of the tables of dependencies the
//! dependency tables share (C-DEPS-1, [`crate::dependencies`]).
//!
//! The rules read what Cargo reads -- the manifests parsed as TOML, every
//! spelling the format allows -- and the table of §5 as CONTRIBUTING.md
//! writes it, a row of one shape ([`row`]). A member is what the root
//! manifest's `[workspace] members` names, a `*` in it one directory's
//! name; a crate is a directory under `crates/` holding a `Cargo.toml`,
//! flat or under its place ([`crate::domains::in_crate`]).

use std::collections::{BTreeMap, BTreeSet};

use atomos_fnmatch::Flags;

use crate::cargo_lock::Graph;
use crate::domains::{crate_name, in_crate, is_crate_manifest};
use crate::version_option::{
    CALLS_FOLLOWED, KIT, Reached, VERSION, answers_its_version, links, makes_the_kits_application,
};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The root manifest.
pub(crate) const ROOT: &str = "Cargo.toml";

/// The book whose §5 holds the table of crates.
const CONTRIBUTING: &str = "CONTRIBUTING.md";

/// The fuzz targets' manifest: ours, though no member (§4).
pub(crate) const FUZZ: &str = "fuzz/Cargo.toml";

/// The tables of a manifest that declare dependencies.
pub(crate) const DEPENDENCY_TABLES: [&str; 3] =
    ["dependencies", "dev-dependencies", "build-dependencies"];

/// The sections a member manifest may have, in the order it has them
/// (§5d rule 2): `[[bin]]`, `[[test]]` and the origin's
/// `[[package.metadata.atomos.origin.upstream]]` as their headers are read.
const SECTIONS: [&str; 12] = [
    "package",
    "package.metadata.atomos",
    "package.metadata.atomos.origin",
    "[package.metadata.atomos.origin.upstream]",
    "package.metadata.deb",
    "[bin]",
    "[test]",
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
    "features",
    "lints",
];

/// The TOML document at `path` of `tree`, read for the rule whose id is
/// `rule`.
///
/// # Errors
///
/// The tree holds no file there, or one that is no UTF-8 or no TOML: the
/// finding of `rule` that says which, at the line where the reading stopped
/// for one that is no TOML.
pub fn toml_of(tree: &Tree, path: &str, rule: &'static str) -> Result<toml::Table, Finding> {
    let unread = |why: String| finding(path, 0, rule, why);
    let bytes = tree
        .file(path)
        .ok_or_else(|| unread(format!("{path} is not there")))?;
    let text = std::str::from_utf8(bytes).map_err(|_| unread(format!("{path} is no UTF-8")))?;
    text.parse::<toml::Table>().map_err(|unparsed| {
        let line = unparsed
            .span()
            .map_or(0, |span| text[..span.start].matches('\n').count() + 1);
        finding(
            path,
            line,
            rule,
            format!("{path} is no TOML: {}", unparsed.message().trim()),
        )
    })
}

/// A finding of `rule` at `path`, line `line`.
pub(crate) fn finding(path: &str, line: usize, rule: &'static str, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// The text of §5 of CONTRIBUTING.md -- from its heading to the next of
/// its level -- with the number of the line before its first, or None
/// where the book has no §5.
fn section_five(contributing: &str) -> Option<(usize, &str)> {
    let start = contributing.find("\n## §5 ")?;
    let rest = &contributing[start + 1..];
    let section = rest.find("\n## ").map_or(rest, |end| &rest[..end]);
    let before = contributing[..=start].matches('\n').count();
    Some((before, section))
}

/// A row of §5's table, `` | `atomos-<name>` | <responsibility> | ``: the
/// crate's name and its responsibility, or None for a line of another
/// shape.
#[must_use]
pub fn row(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("| `")?;
    let (name, rest) = rest.split_once('`')?;
    let responsibility = rest.strip_prefix(" | ")?.strip_suffix(" |")?;
    crate_name(name).then_some((name, responsibility))
}

/// The rows of §5's table: each crate's name, its responsibility and its
/// line; and every line of the table of another shape, with its line.
type Rows<'a> = (Vec<(&'a str, &'a str, usize)>, Vec<(&'a str, usize)>);

/// The rows of the table in `section`, whose first line is line `first`.
fn rows(section: &str, first: usize) -> Rows<'_> {
    let mut rows = Vec::new();
    let mut shapeless = Vec::new();
    for (index, line) in section.lines().enumerate() {
        if !line.starts_with("| `") {
            continue;
        }
        match row(line) {
            Some((name, responsibility)) => rows.push((name, responsibility, first + index)),
            None => shapeless.push((line, first + index)),
        }
    }
    (rows, shapeless)
}

/// Every crate's manifest under `crates/`, in the order of their paths:
/// each directly in a crate's directory ([`is_crate_manifest`]).
pub(crate) fn crate_manifests(tree: &Tree) -> Vec<&str> {
    tree.under(&["crates/"])
        .map(|(path, _)| path)
        .filter(|path| is_crate_manifest(path))
        .collect()
}

/// Every crate's directory in `tree`, by its folder's name -- its
/// package's -- as its manifest, directly in it, says it is there
/// ([`crate::domains::is_crate_manifest`]): `crates/<name>` before the
/// move, `crates/<place>/<name>` after it.
#[must_use]
pub fn crate_directories(tree: &Tree) -> BTreeMap<&str, &str> {
    crate_manifests(tree)
        .into_iter()
        .filter_map(in_crate)
        .map(|krate| (krate.folder, krate.directory))
        .collect()
}

/// Whether the directory name `name` matches `pattern`, a name's part of
/// a member of `[workspace] members`, as `fnmatch(3)` reads it with a
/// backslash a character like any other: the one reading atomos has of
/// Cargo's members (`atomos-cargo` refuses the forms Cargo's `glob` reads
/// otherwise).
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    atomos_fnmatch::matches(pattern, name, Flags::NOESCAPE)
}

/// The directories `pattern` -- a member of `[workspace] members` -- names
/// in `tree`, as Cargo expands it, in order; the pattern itself where it
/// names none, so that a member Cargo cannot find is still named.
fn expanded(tree: &Tree, pattern: &str) -> Vec<String> {
    if !pattern.contains(['*', '?', '[']) {
        return vec![pattern.to_owned()];
    }
    let depth = pattern.split('/').count();
    let mut found = BTreeSet::new();
    for (path, _) in tree.under(&[""]) {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() <= depth {
            continue;
        }
        let directory = &parts[..depth];
        if pattern
            .split('/')
            .zip(directory)
            .all(|(wanted, name)| matches(wanted, name))
        {
            found.insert(directory.join("/"));
        }
    }
    if found.is_empty() {
        vec![pattern.to_owned()]
    } else {
        found.into_iter().collect()
    }
}

/// A package's name in its manifest, where it says one.
pub(crate) fn package_name(manifest: &toml::Table) -> Option<&str> {
    manifest.get("package")?.get("name")?.as_str()
}

/// A member of the workspace whose manifest could be read.
pub(crate) struct Member {
    /// Its directory, from the repository's root.
    pub(crate) directory: String,
    /// Its manifest, read as TOML.
    pub(crate) manifest: toml::Table,
}

/// The workspace's members `root` names, each by its package's name with
/// its directory and its manifest; what cannot be read of them pushed to
/// `found`.
pub(crate) fn members(
    tree: &Tree,
    root: &toml::Table,
    found: &mut Vec<Finding>,
) -> BTreeMap<String, Member> {
    let patterns: Vec<&str> = root
        .get("workspace")
        .and_then(|workspace| workspace.get("members"))
        .and_then(toml::Value::as_array)
        .map_or_else(Vec::new, |members| {
            members.iter().filter_map(toml::Value::as_str).collect()
        });
    let mut members: BTreeMap<String, Member> = BTreeMap::new();
    for pattern in patterns {
        for place in expanded(tree, pattern) {
            let manifest = format!("{place}/Cargo.toml");
            if tree.file(&manifest).is_none() {
                found.push(finding(
                    ROOT,
                    0,
                    TABLE,
                    format!("the workspace names the member {place}, which holds no Cargo.toml"),
                ));
                continue;
            }
            match toml_of(tree, &manifest, TABLE) {
                Ok(read) => match package_name(&read).map(str::to_owned) {
                    Some(name) => {
                        members.insert(
                            name,
                            Member {
                                directory: place,
                                manifest: read,
                            },
                        );
                    }
                    None => found.push(finding(
                        &manifest,
                        0,
                        TABLE,
                        format!("{manifest} names no package"),
                    )),
                },
                Err(unread) => found.push(unread),
            }
        }
    }
    members
}

// ---------------------------------------------------------------------
// §5: the table of crates.
// ---------------------------------------------------------------------

/// The id of the rule of §5's table (decision 0279).
const TABLE: &str = "C-CRATES-1";

/// §5: every member has its row, every row names a member once, every
/// crate under `crates/` is a member.
fn table(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let Some(contributing) = tree
        .file(CONTRIBUTING)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
    else {
        return vec![finding(
            CONTRIBUTING,
            0,
            TABLE,
            "CONTRIBUTING.md is not there, or no UTF-8, and its §5 lists every crate".to_owned(),
        )];
    };
    let Some((first, section)) = section_five(contributing) else {
        return vec![finding(
            CONTRIBUTING,
            0,
            TABLE,
            "CONTRIBUTING.md has no §5, whose table lists every crate".to_owned(),
        )];
    };
    let (rows, shapeless) = rows(section, first + 1);
    for (line, number) in shapeless {
        found.push(finding(
            CONTRIBUTING,
            number,
            TABLE,
            format!(
                "a line of the table of §5 is no row of the form | `atomos-<name>` | <responsibility> |: {line}"
            ),
        ));
    }
    let root = match toml_of(tree, ROOT, TABLE) {
        Ok(root) => root,
        Err(unread) => {
            found.push(unread);
            return found;
        }
    };
    let members = members(tree, &root, &mut found);
    let places: BTreeSet<&str> = members
        .values()
        .map(|member| member.directory.as_str())
        .collect();
    for manifest in crate_manifests(tree) {
        let place = manifest.trim_end_matches("/Cargo.toml");
        if !places.contains(place) {
            found.push(finding(
                manifest,
                0,
                TABLE,
                format!("{place} holds a crate that is no member of the workspace"),
            ));
        }
    }
    let mut counted: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (name, _, line) in &rows {
        let entry = counted.entry(name).or_insert((0, *line));
        entry.0 += 1;
        entry.1 = *line;
    }
    // A member of a name no row can carry is C-WORKSPACE-1's to say.
    for (package, member) in &members {
        let place = &member.directory;
        if crate_name(package) && !counted.contains_key(package.as_str()) {
            found.push(finding(
                &format!("{place}/Cargo.toml"),
                0,
                TABLE,
                format!(
                    "{package}, a member of the workspace ({place}), has no row in the table of §5"
                ),
            ));
        }
    }
    for (name, (count, line)) in counted {
        if !members.contains_key(name) {
            found.push(finding(
                CONTRIBUTING,
                line,
                TABLE,
                format!(
                    "the table of §5 has a row for {name}, which is no member of the workspace"
                ),
            ));
        }
        if count > 1 {
            found.push(finding(
                CONTRIBUTING,
                line,
                TABLE,
                format!("the table of §5 has {count} rows for {name}"),
            ));
        }
    }
    found
}

/// The table's cases' workspace: two members, each with its manifest.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\"]\n",
);
/// The first member's manifest.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n",
);
/// The second member's manifest.
const BETA: (&str, &str) = (
    "crates/atomos-beta/Cargo.toml",
    "[package]\nname = \"atomos-beta\"\n",
);
/// A book whose §5 lists both, a row each.
const LISTED: (&str, &str) = (
    CONTRIBUTING,
    "# Contributing\n\n## §5 Workspace\n\n| Crate | Responsibility |\n| --- | --- |\n| `atomos-alpha` | One |\n| `atomos-beta` | Two |\n\n## §6 Next\n",
);

/// §5's rule.
pub(crate) const CRATE_TABLE: Rule = Rule {
    id: TABLE,
    statement: "the table of §5 and the workspace's members are one list: a row a member, every crate under crates/ a member",
    verifies: &[],
    // A table matched to the tree (measurement 0182).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, ROOT, "crates/"],
    reads: Reads::Text,
    check: table,
    breakers: Cases::of(&[
        Breaker {
            name: "a member without its row",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n## §5 Workspace\n\n| `atomos-alpha` | One |\n\n## §6 Next\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 0,
                says: "has no row in the table of",
            }]),
        },
        Breaker {
            name: "a row of no member",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n## §5 Workspace\n\n| `atomos-alpha` | One |\n| `atomos-beta` | Two |\n| `atomos-gamma` | Three |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 7,
                says: "has a row for atomos-gamma, which is no member of the workspace",
            }]),
        },
        Breaker {
            name: "a member's row twice",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n## §5 Workspace\n\n| `atomos-alpha` | One |\n| `atomos-beta` | Two |\n| `atomos-alpha` | One again |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 7,
                says: "has 2 rows for atomos-alpha",
            }]),
        },
        Breaker {
            name: "a crate under crates/ that is no member",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                LISTED,
                (
                    "crates/atomos-gamma/Cargo.toml",
                    "[package]\nname = \"atomos-gamma\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gamma/Cargo.toml",
                line: 0,
                says: "holds a crate that is no member of the workspace",
            }]),
        },
        Breaker {
            name: "a member renamed in its manifest",
            files: &[
                WORKSPACE,
                ALPHA,
                (
                    "crates/atomos-beta/Cargo.toml",
                    "[package]\nname = \"atomos-beta-renamed\"\n",
                ),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "atomos-beta-renamed, a member of the workspace (crates/atomos-beta), has no row",
                },
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 8,
                    says: "has a row for atomos-beta, which is no member of the workspace",
                },
            ]),
        },
        Breaker {
            name: "a line of the table in another shape",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n## §5 Workspace\n\n| `atomos-alpha` | One |\n| `atomos-beta` | Two\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 6,
                    says: "is no row of the form",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "has no row in the table of",
                },
            ]),
        },
        Breaker {
            name: "a member that holds no manifest",
            files: &[WORKSPACE, ALPHA, LISTED],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "Cargo.toml",
                    line: 0,
                    says: "names the member crates/atomos-beta, which holds no Cargo.toml",
                },
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 8,
                    says: "has a row for atomos-beta, which is no member of the workspace",
                },
            ]),
        },
        Breaker {
            name: "the table moved out of §5",
            files: &[
                WORKSPACE,
                ALPHA,
                BETA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n| `atomos-alpha` | One |\n| `atomos-beta` | Two |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 0,
                says: "whose table lists every crate",
            }]),
        },
        Breaker {
            name: "no book at all",
            files: &[WORKSPACE, ALPHA, BETA],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "CONTRIBUTING.md",
                line: 0,
                says: "CONTRIBUTING.md is not there",
            }]),
        },
        Breaker {
            name: "a root manifest that is no TOML",
            files: &[(ROOT, "[workspace\n"), ALPHA, BETA, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.toml",
                line: 1,
                says: "Cargo.toml is no TOML",
            }]),
        },
        Breaker {
            name: "a member's manifest that names no package",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-beta/Cargo.toml", "[lib]\n"),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "names no package",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "crates/atomos-beta holds a crate that is no member of the workspace",
                },
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 8,
                    says: "the table of \u{a7}5 has a row for atomos-beta, which is no member of the workspace",
                },
            ]),
        },
        Breaker {
            name: "a member's manifest that is no TOML",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-beta/Cargo.toml", "[package\n"),
                LISTED,
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 1,
                    says: "crates/atomos-beta/Cargo.toml is no TOML",
                },
                Expected {
                    path: "crates/atomos-beta/Cargo.toml",
                    line: 0,
                    says: "crates/atomos-beta holds a crate that is no member of the workspace",
                },
                Expected {
                    path: "CONTRIBUTING.md",
                    line: 8,
                    says: "the table of \u{a7}5 has a row for atomos-beta, which is no member of the workspace",
                },
            ]),
        },
        Breaker {
            name: "a pattern of members that names no directory",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"tools/*\"]\n",
                ),
                ALPHA,
                (
                    CONTRIBUTING,
                    "# Contributing\n\n## §5 Workspace\n\n| `atomos-alpha` | One |\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.toml",
                line: 0,
                says: "names the member tools/*, which holds no Cargo.toml",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "two members, each with its row",
            files: &[WORKSPACE, ALPHA, BETA, LISTED],
            links: &[],
        },
        Case {
            name: "the members by a pattern",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
                ALPHA,
                BETA,
                LISTED,
            ],
            links: &[],
        },
    ]),
};

// ---------------------------------------------------------------------
// §5d rule 1: every dependency from the workspace, the fuzz lock at the
// workspace's versions.
// ---------------------------------------------------------------------

/// The id of the rule of §5d rule 1 (decision 0279).
const ONCE: &str = "C-DEPS-2";

/// The workspace's lock.
const LOCK: &str = "Cargo.lock";

/// The fuzz targets' lock.
const FUZZ_LOCK: &str = "fuzz/Cargo.lock";

/// The versions Cargo counts as compatible with `version`: the same major,
/// or the same minor below 1.0, or the same patch below 0.1 -- as a key;
/// None for a version of no `major.minor.patch` shape.
#[must_use]
pub fn compatibility(version: &str) -> Option<(u64, u64, u64)> {
    let digits = |part: &str| -> Option<u64> {
        let end = part
            .find(|character: char| !character.is_ascii_digit())
            .unwrap_or(part.len());
        part[..end].parse().ok().filter(|_| end > 0)
    };
    let mut parts = version.splitn(3, '.');
    let major = parts.next().and_then(|part| part.parse::<u64>().ok())?;
    let minor = parts.next().and_then(|part| part.parse::<u64>().ok())?;
    let patch = parts.next().and_then(digits)?;
    Some(if major > 0 {
        (major, u64::MAX, u64::MAX)
    } else if minor > 0 {
        (0, minor, u64::MAX)
    } else {
        (0, 0, patch)
    })
}

/// §5d rule 1: every member's dependency written `{ workspace = true }`,
/// and the fuzz targets' lock resolving each crate it shares with the
/// workspace's at the workspace's version, wherever Cargo counts the two
/// compatible.
fn once(tree: &Tree) -> Vec<Finding> {
    let mut found = inherited(tree);
    found.extend(fuzz_lock(tree));
    found
}

/// Every member's dependency written `{ workspace = true }`, naming no
/// source of its own.
fn inherited(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for manifest in crate_manifests(tree) {
        // A manifest that is no TOML is §5's one finding, which reads
        // every member's.
        let Ok(read) = toml_of(tree, manifest, ONCE) else {
            continue;
        };
        for table in DEPENDENCY_TABLES {
            for (dependency, value) in read
                .get(table)
                .and_then(toml::Value::as_table)
                .into_iter()
                .flatten()
            {
                let inherited = value
                    .get("workspace")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false);
                if !value.is_table() || !inherited {
                    found.push(finding(
                        manifest,
                        0,
                        ONCE,
                        format!(
                            "[{table}] {dependency} is written {value}, not {{ workspace = true }}"
                        ),
                    ));
                } else if ["version", "path", "git"]
                    .iter()
                    .any(|key| value.get(key).is_some())
                {
                    found.push(finding(
                        manifest,
                        0,
                        ONCE,
                        format!("[{table}] {dependency} inherits from the workspace and names its own source as well"),
                    ));
                }
            }
        }
    }
    found
}

/// The fuzz targets' lock resolving each crate it shares with the
/// workspace's at the workspace's version, wherever Cargo counts the two
/// compatible.
fn fuzz_lock(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    if tree.file(FUZZ).is_none() {
        found.push(finding(
            FUZZ,
            0,
            ONCE,
            "fuzz/Cargo.toml is not there, and the fuzz lock's check reads it: a check with nothing to read holds nothing (§10)".to_owned(),
        ));
        return found;
    }
    if tree.file(FUZZ_LOCK).is_none() {
        found.push(finding(
            FUZZ_LOCK,
            0,
            ONCE,
            "fuzz/Cargo.lock is missing, and fuzz/Cargo.toml resolves through it: cargo generate-lockfile --manifest-path fuzz/Cargo.toml, then commit it".to_owned(),
        ));
        return found;
    }
    let read = |path: &str| match Graph::of(tree, path) {
        None => Err(finding(path, 0, ONCE, format!("{path} is not there"))),
        Some(Err((line, message))) => Err(finding(path, line, ONCE, message)),
        Some(Ok(graph)) => Ok(graph),
    };
    let (workspace, fuzz) = match (read(LOCK), read(FUZZ_LOCK)) {
        (Ok(workspace), Ok(fuzz)) => (workspace, fuzz),
        (Err(unread), _) | (_, Err(unread)) => {
            found.push(unread);
            return found;
        }
    };
    let (workspace, fuzz) = (workspace.versions(), fuzz.versions());
    for (name, theirs) in &fuzz {
        let Some(ours) = workspace.get(name) else {
            continue;
        };
        for version in theirs.difference(ours) {
            let wanted: Vec<&str> = ours
                .iter()
                .filter(|other| {
                    compatibility(other).is_some() && compatibility(other) == compatibility(version)
                })
                .copied()
                .collect();
            if !wanted.is_empty() {
                found.push(finding(
                    FUZZ_LOCK,
                    0,
                    ONCE,
                    format!(
                        "fuzz/Cargo.lock resolves {name} {version}, and the workspace's lock {}: cargo update --manifest-path fuzz/Cargo.toml -p {name}@{version} --precise {}",
                        wanted.join(" "),
                        wanted[0]
                    ),
                ));
            }
        }
    }
    found
}

/// A lock of one package, `syn` at 2.0.1.
const LOCK_SYN_201: &str = "version = 4\n\n[[package]]\nname = \"syn\"\nversion = \"2.0.1\"\n";
/// The fuzz targets' manifest.
const FUZZ_MANIFEST: (&str, &str) = (FUZZ, "[package]\nname = \"atomos-fuzz\"\n");

/// §5d rule 1's rule.
pub(crate) const WORKSPACE_VERSIONS: Rule = Rule {
    id: ONCE,
    statement: "every dependency versioned once, in the root manifest, and the fuzz targets' lock at the workspace's versions",
    verifies: &[],
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[LOCK, "crates/", "fuzz/Cargo.lock", FUZZ],
    reads: Reads::Text,
    check: once,
    breakers: Cases::of(&[
        Breaker {
            name: "a member's dependency with a version of its own",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nsyn = \"2\"\n",
                ),
                (LOCK, LOCK_SYN_201),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "[dependencies] syn is written \"2\", not { workspace = true }",
            }]),
        },
        Breaker {
            name: "a dependency inherited with a path of its own",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\nsyn = { workspace = true, path = \"../syn\" }\n",
                ),
                (LOCK, LOCK_SYN_201),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "inherits from the workspace and names its own source as well",
            }]),
        },
        Breaker {
            name: "the fuzz lock a compatible version behind",
            files: &[
                (LOCK, LOCK_SYN_201),
                FUZZ_MANIFEST,
                (
                    FUZZ_LOCK,
                    "version = 4\n\n[[package]]\nname = \"syn\"\nversion = \"2.0.0\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.lock",
                line: 0,
                says: "fuzz/Cargo.lock resolves syn 2.0.0, and the workspace's lock 2.0.1",
            }]),
        },
        Breaker {
            name: "no fuzz manifest to read",
            files: &[(LOCK, LOCK_SYN_201)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.toml",
                line: 0,
                says: "fuzz/Cargo.toml is not there",
            }]),
        },
        Breaker {
            name: "no fuzz lock beside the fuzz manifest",
            files: &[(LOCK, LOCK_SYN_201), FUZZ_MANIFEST],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/Cargo.lock",
                line: 0,
                says: "fuzz/Cargo.lock is missing",
            }]),
        },
        Breaker {
            name: "a lock Cargo does not write",
            files: &[
                (LOCK, "[[package]\n"),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "Cargo.lock",
                line: 1,
                says: "Cargo.lock is no lock Cargo writes",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "inherited dependencies and one version of a shared crate",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nsyn = { workspace = true, features = [\"full\"] }\n",
                ),
                (LOCK, LOCK_SYN_201),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
        },
        Case {
            name: "a version of the fuzz harness's own, incompatible with the workspace's",
            files: &[
                (LOCK, LOCK_SYN_201),
                FUZZ_MANIFEST,
                (
                    FUZZ_LOCK,
                    "version = 4\n\n[[package]]\nname = \"syn\"\nversion = \"1.0.109\"\n\n[[package]]\nname = \"arbitrary\"\nversion = \"1.4.2\"\n",
                ),
            ],
            links: &[],
        },
    ]),
};

// ---------------------------------------------------------------------
// §5d rule 2: a member manifest's shape.
// ---------------------------------------------------------------------

/// The id of the rule of §5d rule 2 (decision 0279).
pub(crate) const SHAPE: &str = "C-MANIFEST-1";

/// The order a table of dependencies lists its names in (§5d rule 2): by
/// their bytes, as the shape rule holds it and the fixer writes it.
pub(crate) fn dependency_order(left: &str, right: &str) -> std::cmp::Ordering {
    left.cmp(right)
}

/// Where the section `header`, as [`headers`] reads it, stands in §5d
/// rule 2's order; none for a section the rule does not name.
pub(crate) fn section_rank(header: &str) -> Option<usize> {
    SECTIONS.iter().position(|section| *section == header)
}

/// The headers of a TOML text, each as it is written between its
/// brackets -- `package`, `[bin]` for `[[bin]]` -- with its line ([`header`]).
pub(crate) fn headers(text: &str) -> Vec<(String, usize)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| Some((header(line)?, index + 1)))
        .collect()
}

/// The header `line` is, as it is written between its brackets; none for a
/// line that is no header. The header ends at its own closing bracket -- a
/// bracket within a quoted key is the key's -- and what follows it on the
/// line is a comment or nothing.
fn header(line: &str) -> Option<String> {
    let rest = line.strip_prefix('[')?;
    let (array, rest) = rest
        .strip_prefix('[')
        .map_or((false, rest), |rest| (true, rest));
    let mut quote = None;
    let mut escaped = false;
    let mut close = None;
    for (at, character) in rest.char_indices() {
        match quote {
            Some('"') if escaped => escaped = false,
            Some('"') if character == '\\' => escaped = true,
            Some(open) if character == open => quote = None,
            None if matches!(character, '"' | '\'') => quote = Some(character),
            None if character == '[' => return None,
            None if character == ']' => {
                close = Some(at);
                break;
            }
            Some(_) | None => {}
        }
    }
    let key = &rest[..close?];
    let after = &rest[close? + 1..];
    let after = if array {
        after.strip_prefix(']')?
    } else {
        after
    }
    .trim_start();
    if key.is_empty() || !(after.is_empty() || after.starts_with('#')) {
        return None;
    }
    Some(if array {
        format!("[{key}]")
    } else {
        key.to_owned()
    })
}

/// The sections of `manifest`, whose package is `name` and whose text is
/// `text`, held to §5d rule 2's order; what breaks it pushed to `found`.
fn sections(manifest: &str, name: &str, text: &str, found: &mut Vec<Finding>) {
    let mut rank: Option<usize> = None;
    for (header, line) in headers(text) {
        match section_rank(&header) {
            None => found.push(finding(
                manifest,
                line,
                SHAPE,
                format!("[{header}] is not one of the sections §5d rule 2 names"),
            )),
            Some(_) if header == "package.metadata.deb" && name != "atomos-cli" => {
                found.push(finding(
                    manifest,
                    line,
                    SHAPE,
                    format!("[{header}] is the Debian package, and that is atomos-cli alone"),
                ));
            }
            Some(position) => match rank {
                Some(before) if position < before => found.push(finding(
                    manifest,
                    line,
                    SHAPE,
                    format!("[{header}] comes after [{}]", SECTIONS[before]),
                )),
                _ => rank = Some(position),
            },
        }
    }
}

/// §5d rule 2: the sections in their order, `publish` inherited, the
/// description the sentence of §5's table, each table of dependencies in
/// the order of their names, and a program an image carries or a command
/// line installed linking [`VERSION`], or linking the [`KIT`] and making
/// its application by the kit's `program::application`
/// ([`crate::version_option`]).
fn shape(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let sentences: BTreeMap<&str, &str> = tree
        .file(CONTRIBUTING)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(section_five)
        .map_or_else(BTreeMap::new, |(first, section)| {
            rows(section, first)
                .0
                .into_iter()
                .map(|(name, responsibility, _)| (name, responsibility))
                .collect()
        });
    for manifest in crate_manifests(tree) {
        // A manifest that is no TOML is §5's one finding, which reads
        // every member's.
        let Ok(read) = toml_of(tree, manifest, SHAPE) else {
            continue;
        };
        let name = package_name(&read).unwrap_or(manifest);
        let package = read.get("package");
        let said = package
            .and_then(|package| package.get("description"))
            .and_then(toml::Value::as_str);
        if let Some(sentence) = sentences.get(name)
            && said != Some(*sentence)
        {
            found.push(finding(
                manifest,
                0,
                SHAPE,
                format!(
                    "the description \"{}\" is not the sentence of the table of §5, \"{sentence}\"",
                    said.unwrap_or("")
                ),
            ));
        }
        let inherited = package
            .and_then(|package| package.get("publish"))
            .and_then(toml::Value::as_table)
            .is_some_and(|publish| {
                publish.len() == 1
                    && publish.get("workspace").and_then(toml::Value::as_bool) == Some(true)
            });
        if !inherited {
            found.push(finding(
                manifest,
                0,
                SHAPE,
                "publish is not inherited from [workspace.package]".to_string(),
            ));
        }
        dependencies_in_order(tree, manifest, &mut found);
        if answers_its_version(&read) && !links(&read, VERSION) {
            let reached = if links(&read, KIT) {
                makes_the_kits_application(tree, manifest, &read)
            } else {
                Reached::Not
            };
            let said = match reached {
                Reached::Kit => None,
                Reached::Not => Some(format!(
                    "{name} builds a program an image carries or a command line installed, and neither depends on {VERSION}, its answer to --version, nor links {KIT} and makes its application by the kit's program::application, which answers by it (decision 0068)"
                )),
                Reached::Limit => Some(format!(
                    "{name} builds a program an image carries or a command line installed and does not depend on {VERSION}; its start was followed through {CALLS_FOLLOWED} functions of its own without reaching the kit's program::application, and calls more: the rule follows no further, so whether it answers --version is not read -- the kit's call nearer its main, or {VERSION} (decision 0068)"
                )),
            };
            if let Some(said) = said {
                found.push(finding(manifest, 0, SHAPE, said));
            }
        }
        let text = tree
            .file(manifest)
            .map_or_else(Default::default, String::from_utf8_lossy);
        sections(manifest, name, &text, &mut found);
    }
    found
}

/// §5d rule 2's dependency order: each table of dependencies of the member
/// manifest at `manifest` as the fixer reads it, its names in its body, one
/// reading for both ([`crate::form::tables`]), a name before the one it
/// follows found.
fn dependencies_in_order(tree: &Tree, manifest: &str, found: &mut Vec<Finding>) {
    let Some(Ok((text, document))) = tree
        .file(manifest)
        .map(|bytes| crate::form::read_manifest(manifest, bytes))
    else {
        return;
    };
    for table in crate::form::tables(text, document.get_ref())
        .iter()
        .filter(|table| table.named)
    {
        for pair in table.keys.windows(2) {
            if dependency_order(&pair[1].name, &pair[0].name).is_lt() {
                found.push(crate::form::finding_at(
                    manifest,
                    text,
                    pair[1].start,
                    SHAPE,
                    format!(
                        "[{}] lists {} after {}, out of order",
                        table.name, pair[1].name, pair[0].name
                    ),
                ));
            }
        }
    }
}

/// A member manifest of the shape §5d rule 2 asks, its description its row's.
const SHAPED: (&str, &str) = (
    "crates/atomos-a/Cargo.toml",
    "[package]\nname = \"atomos-a\"\npublish.workspace = true\ndescription = \"One\"\n\n[[bin]]\nname = \"a\"\n\n[dependencies]\nalpha = { workspace = true }\nbeta = { workspace = true }\n\n[lints]\nworkspace = true\n",
);
/// The book whose table holds atomos-a's sentence.
const SENTENCE: (&str, &str) = (
    CONTRIBUTING,
    "# Contributing\n\n## §5 Workspace\n\n| `atomos-a` | One |\n",
);

/// §5d rule 2's rule.
pub(crate) const MANIFEST_SHAPE: Rule = Rule {
    id: SHAPE,
    statement: "a member manifest has its sections in one order, inherits publish, says its row's sentence, lists its dependencies by name, and a program an image carries or a command line installed depends on atomos-version, or links atomos-desktop-kit and its main reaches the kit's program::application",
    verifies: &[],
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, "crates/"],
    reads: Reads::Rust,
    check: shape,
    breakers: Cases::of(&[
        Breaker {
            name: "a description that is not the table's sentence",
            files: &[
                SENTENCE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\ndescription = \"Another\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "the description \"Another\" is not the sentence of the table of",
            }]),
        },
        Breaker {
            name: "no description where the table has a sentence",
            files: &[
                SENTENCE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "the description \"\" is not the sentence of the table of",
            }]),
        },
        Breaker {
            name: "publish not inherited",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish = false\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "publish is not inherited from [workspace.package]",
            }]),
        },
        Breaker {
            name: "dependencies out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\nbeta = { workspace = true }\nalpha = { workspace = true }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 7,
                says: "[dependencies] lists alpha after beta, out of order",
            }]),
        },
        Breaker {
            name: "a section §5d rule 2 does not name",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[badges]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "[badges] is not one of the sections",
            }]),
        },
        Breaker {
            name: "the Debian package's section in another crate",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 5,
                says: "is the Debian package, and that is atomos-cli alone",
            }]),
        },
        Breaker {
            name: "a program an image carries without atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\nalpha = { workspace = true }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a command line installed without atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a program linking the kit whose main is its own",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() {\n    println!(\"a\");\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a program linking the kit whose application is another module's",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use other::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a program run by the kit's Program whose application is its own",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::Program;\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\nfn application() -> adw::Application {\n    adw::Application::builder().build()\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a program whose kit's application is made in a function its start never calls",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(|| adw::Application::builder().build())\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links",
            }]),
        },
        Breaker {
            name: "a program whose start reaches the kit's application past the calls the rule follows",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    first()\n}\n\nfn first() -> glib::ExitCode {\n    second()\n}\n\nfn second() -> glib::ExitCode {\n    third()\n}\n\nfn third() -> glib::ExitCode {\n    fourth()\n}\n\nfn fourth() -> glib::ExitCode {\n    application().run()\n}\n\nfn application() -> adw::Application {\n    program::application(&PROGRAM, flags())\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a builds a program an image carries or a command line installed and does not depend on atomos-version; its start was followed through 4 functions of its",
            }]),
        },
        Breaker {
            name: "the program's facts after its dependencies",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\natomos-version = { workspace = true }\n\n[package.metadata.atomos]\nrole = \"app\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 8,
                says: "[package.metadata.atomos] comes after [dependencies]",
            }]),
        },
        Breaker {
            name: "the domain's declaration after the Debian package",
            files: &[(
                "crates/atomos-cli/Cargo.toml",
                "[package]\nname = \"atomos-cli\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n\n[package.metadata.atomos]\ndomain = \"cli\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-cli/Cargo.toml",
                line: 8,
                says: "[package.metadata.atomos] comes after [package.metadata.deb]",
            }]),
        },
        Breaker {
            name: "sections out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 8,
                says: "[dependencies] comes after [lints]",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a manifest of the shape, its description the table's",
            files: &[SENTENCE, SHAPED],
            links: &[],
        },
        Case {
            name: "a program an image carries, its facts first, linking atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[[bin]]\nname = \"a\"\n\n[dependencies]\natomos-version = { workspace = true }\n",
            )],
            links: &[],
        },
        Case {
            name: "a command line linking atomos-version renamed",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n\n[dependencies]\nversion = { package = \"atomos-version\", workspace = true }\n",
            )],
            links: &[],
        },
        Case {
            name: "a program linking the kit, run by its Program, its application the kit's",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    run_with(&READER)\n}\n\npub fn run_with(reader: &Reader) -> glib::ExitCode {\n    let code = PROGRAM.run(|| application(reader));\n    code\n}\n\nfn application(reader: &Reader) -> adw::Application {\n    let application = program::application(&PROGRAM, flags());\n    application\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program linking the kit whose Program runs the function it is handed by name",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::{self, Program};\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    PROGRAM.run(application)\n}\n\npub fn application() -> adw::Application {\n    made(flags())\n}\n\nfn made(flags: gio::ApplicationFlags) -> adw::Application {\n    program::application(&PROGRAM, flags)\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program linking the kit that runs the kit's application with its own arguments",
            files: &[
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\natomos-desktop-kit = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() -> glib::ExitCode {\n    atomos_a::application::run()\n}\n",
                ),
                (
                    "crates/atomos-a/src/application.rs",
                    "use atomos_desktop_kit::program::Program;\n\npub static PROGRAM: Program = Program {};\n\npub fn run() -> glib::ExitCode {\n    match arguments() {\n        Ok(given) => application().run_with_args(&given),\n        Err(_) => glib::ExitCode::FAILURE,\n    }\n}\n\nfn application() -> adw::Application {\n    atomos_desktop_kit::program::application(&PROGRAM, flags())\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a tool of the workspace's own, which need not link atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"tool\"\n",
            )],
            links: &[],
        },
        Case {
            name: "atomos-cli with its domain and its Debian package",
            files: &[(
                "crates/atomos-cli/Cargo.toml",
                "[package]\nname = \"atomos-cli\"\npublish.workspace = true\n\n[package.metadata.atomos]\ndomain = \"cli\"\n\n[package.metadata.deb]\nassets = []\n\n[[test]]\nname = \"t\"\n\n[features]\n",
            )],
            links: &[],
        },
    ]),
};

// ---------------------------------------------------------------------
// The tables of dependencies, as the rules read them.
// ---------------------------------------------------------------------

/// The table of dependencies a crate's own code is built with: its
/// `[dependencies]`, and each target's.
pub(crate) const BUILT_WITH: [&str; 1] = ["dependencies"];

/// The entries of the tables of dependencies `kinds` of a manifest, the
/// crate's own and each target's, in order: each its key and its value --
/// the one walk of those tables, which [`packages`] and the owner table's
/// rule of path dependencies read.
pub(crate) fn entries<'m>(
    manifest: &'m toml::Table,
    kinds: &[&str],
) -> Vec<(&'m str, &'m toml::Value)> {
    let mut tables: Vec<&toml::Table> = kinds
        .iter()
        .filter_map(|table| manifest.get(*table).and_then(toml::Value::as_table))
        .collect();
    for target in manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(toml::Table::values)
    {
        tables.extend(
            kinds
                .iter()
                .filter_map(|table| target.get(*table).and_then(toml::Value::as_table)),
        );
    }
    tables
        .into_iter()
        .flat_map(toml::Table::iter)
        .map(|(key, value)| (key.as_str(), value))
        .collect()
}

/// The packages the tables of dependencies `kinds` of a manifest name,
/// the crate's own and each target's ([`entries`]): each by the name of
/// the package -- a dependency renamed is its `package`'s, written in the
/// entry or, for one inherited, in `inherited`, the root's
/// `[workspace.dependencies]`, where Cargo reads it; an empty `package`
/// names none, and the entry's key is the package's name where none is
/// named.
pub(crate) fn packages(
    manifest: &toml::Table,
    inherited: Option<&toml::Table>,
    kinds: &[&str],
) -> BTreeSet<String> {
    entries(manifest, kinds)
        .into_iter()
        .map(|(key, value)| {
            let from_the_workspace =
                value.get("workspace").and_then(toml::Value::as_bool) == Some(true);
            let origin = inherited
                .filter(|_| from_the_workspace)
                .and_then(|table| table.get(key));
            renamed(value)
                .or_else(|| origin.and_then(renamed))
                .unwrap_or(key)
                .to_owned()
        })
        .collect()
}

/// A dependency a manifest declares, as Cargo reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Declared {
    /// The key it is declared under: the name the dependent's code and
    /// features call it by.
    pub(crate) key: String,
    /// The package's name: the entry's `package`, written in the entry or,
    /// for one inherited, in the root's `[workspace.dependencies]`, where
    /// Cargo reads it -- else the key.
    pub(crate) package: String,
    /// The features it enables: the entry's own, and, for one inherited,
    /// the workspace entry's beside them, as Cargo adds them.
    pub(crate) features: Vec<String>,
}

/// The `features` of a dependency's entry.
fn features_of(entry: &toml::Value) -> impl Iterator<Item = String> + '_ {
    entry
        .get("features")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_owned)
}

/// Every dependency `manifest` declares, in every table of dependencies, a
/// target's included, in order ([`entries`]); one inherited read with
/// `inherited`, the root's `[workspace.dependencies]`.
pub(crate) fn declared(manifest: &toml::Table, inherited: Option<&toml::Table>) -> Vec<Declared> {
    entries(manifest, &DEPENDENCY_TABLES)
        .into_iter()
        .map(|(key, value)| {
            let from_the_workspace =
                value.get("workspace").and_then(toml::Value::as_bool) == Some(true);
            let origin = inherited
                .filter(|_| from_the_workspace)
                .and_then(|table| table.get(key));
            let mut features: Vec<String> = features_of(value).collect();
            if let Some(origin) = origin {
                features.extend(features_of(origin));
                features.sort();
                features.dedup();
            }
            Declared {
                key: key.to_owned(),
                package: renamed(value)
                    .or_else(|| origin.and_then(renamed))
                    .unwrap_or(key)
                    .to_owned(),
                features,
            }
        })
        .collect()
}

/// The workspace's manifest, [`ROOT`], read for `rule`: none where the
/// tree holds none.
///
/// # Errors
///
/// The finding of `rule` that it is no UTF-8 or no TOML ([`toml_of`]).
pub(crate) fn root_manifest(
    tree: &Tree,
    rule: &'static str,
) -> Result<Option<toml::Table>, Finding> {
    tree.file(ROOT)
        .map(|_| toml_of(tree, ROOT, rule))
        .transpose()
}

/// The `[workspace.dependencies]` of a manifest, if it has them.
pub(crate) fn workspace_dependencies(manifest: &toml::Table) -> Option<&toml::Table> {
    manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
}

/// The package a dependency's `entry` names in its `package`, where it
/// names one that is not empty.
pub(crate) fn renamed(entry: &toml::Value) -> Option<&str> {
    entry
        .get("package")
        .and_then(toml::Value::as_str)
        .filter(|name| !name.is_empty())
}

/// Whether `text` names `word` as a word: neither a letter, a digit, `_`
/// nor `-` beside it.
pub(crate) fn names(text: &str, word: &str) -> bool {
    let part = |character: char| {
        character.is_ascii_lowercase()
            || character.is_ascii_digit()
            || character == '_'
            || character == '-'
    };
    text.match_indices(word).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(part)
            && !text[at + word.len()..].chars().next().is_some_and(part)
    })
}

#[cfg(test)]
mod tests;
