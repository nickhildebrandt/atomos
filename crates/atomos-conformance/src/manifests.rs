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
use std::rc::Rc;

use crate::cargo_lock::Graph;
use crate::domains::{crate_name, in_crate, is_crate_manifest};
use crate::version_option::{
    CALLS_FOLLOWED, KIT, Reached, VERSION, answers_its_version, links, makes_the_kits_application,
};
use crate::{Case, Class, Finding, Reach, Rule, Set, Tree};

/// The root manifest.
pub(crate) const ROOT: &str = "Cargo.toml";

/// The book whose §5 holds the table of crates.
const CONTRIBUTING: &str = "CONTRIBUTING.md";

/// The fuzz targets' manifest: ours, though no member (§4).
const FUZZ: &str = "fuzz/Cargo.toml";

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
    let bytes = tree
        .file(path)
        .ok_or_else(|| finding(path, 0, rule, format!("{path} is not there")))?;
    // Parsed once in a run of the rules, however many read the document.
    let parsed = crate::syntax::toml_parsed(path, bytes, || {
        let text = std::str::from_utf8(bytes).map_err(|_| (0, format!("{path} is no UTF-8")))?;
        text.parse::<toml::Table>()
            .map(Rc::new)
            .map_err(|unparsed| {
                let line = unparsed
                    .span()
                    .map_or(0, |span| text[..span.start].matches('\n').count() + 1);
                (
                    line,
                    format!("{path} is no TOML: {}", unparsed.message().trim()),
                )
            })
    });
    parsed
        .map(|table| (*table).clone())
        .map_err(|(line, why)| finding(path, line, rule, why))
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

/// Whether the directory name `name` matches `pattern`, a `*` in it any
/// run of characters.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    // Greedy, going back to the last `*` alone: linear in the pattern for
    // each place of the name, however many stars a pattern holds.
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut at, mut of) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while of < name.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, of));
                at += 1;
            }
            Some(byte) if *byte == name[of] => {
                at += 1;
                of += 1;
            }
            _ => match star {
                Some((star_at, from)) => {
                    at = star_at + 1;
                    of = from + 1;
                    star = Some((star_at, from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[at..].iter().all(|byte| *byte == b'*')
}

/// The directories `pattern` -- a member of `[workspace] members` -- names
/// in `tree`, as Cargo expands it, in order; the pattern itself where it
/// names none, so that a member Cargo cannot find is still named.
fn expanded(tree: &Tree, pattern: &str) -> Vec<String> {
    if !pattern.contains('*') {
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
    paragraph: "§5",
    holds: "the table of §5 and the workspace's members are one list: a row a member, every crate under crates/ a member",
    // A table matched to the tree (measurement 0182).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, ROOT, "crates/"],
    check: table,
    breakers: &[
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "a member that holds no manifest",
            files: &[WORKSPACE, ALPHA, LISTED],
            links: &[],
        },
        Case {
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
        },
        Case {
            name: "no book at all",
            files: &[WORKSPACE, ALPHA, BETA],
            links: &[],
        },
        Case {
            name: "a root manifest that is no TOML",
            files: &[(ROOT, "[workspace\n"), ALPHA, BETA, LISTED],
            links: &[],
        },
        Case {
            name: "a member's manifest that names no package",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-beta/Cargo.toml", "[lib]\n"),
                LISTED,
            ],
            links: &[],
        },
        Case {
            name: "a member's manifest that is no TOML",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-beta/Cargo.toml", "[package\n"),
                LISTED,
            ],
            links: &[],
        },
        Case {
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
        },
    ],
    passers: &[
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
    ],
};

// ---------------------------------------------------------------------
// C-WORKSPACE-1: every crate named for atomos.
// ---------------------------------------------------------------------

/// C-WORKSPACE-1's id.
const NAMED: &str = "C-WORKSPACE-1";

/// C-WORKSPACE-1: every member of the workspace, and the fuzz targets'
/// package, named `atomos-` and its words (STD-NAME-05). A root manifest
/// or a member's that is no TOML is §5's finding, and passed over here.
fn named(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let Ok(root) = toml_of(tree, ROOT, NAMED) else {
        return found;
    };
    let mut unread = Vec::new();
    let mut crates: Vec<(String, String)> = members(tree, &root, &mut unread)
        .into_iter()
        .map(|(name, member)| (name, format!("{}/Cargo.toml", member.directory)))
        .collect();
    if let Ok(fuzz) = toml_of(tree, FUZZ, NAMED)
        && let Some(name) = package_name(&fuzz)
    {
        crates.push((name.to_owned(), FUZZ.to_owned()));
    }
    for (name, manifest) in crates {
        if !crate_name(&name) {
            found.push(finding(
                &manifest,
                0,
                NAMED,
                format!(
                    "{name} is no name of atomos's: a crate atomos builds is named atomos- and \
                     words of lower-case letters and digits, a hyphen between two (STD-NAME-05)"
                ),
            ));
        }
    }
    found
}

/// C-WORKSPACE-1's rule.
pub(crate) const WORKSPACE_NAMES: Rule = Rule {
    id: NAMED,
    paragraph: "\u{a7}5",
    holds: "every crate of the workspace and the fuzz targets' package is named atomos- and \
            lower-case words",
    // Each name matched to the one form the owner set (decision 0279's
    // class P).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, "crates/", FUZZ],
    check: named,
    breakers: &[
        Case {
            name: "a member named for another",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/helper\"]\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                ("crates/helper/Cargo.toml", "[package]\nname = \"helper\"\n"),
            ],
            links: &[],
        },
        Case {
            name: "a member's name with an empty word",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/atomos-a\"]\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos--a\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the fuzz targets named for another",
            files: &[
                (ROOT, "[workspace]\nmembers = [\"crates/atomos-a\"]\n"),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n",
                ),
                (FUZZ, "[package]\nname = \"fuzz\"\n"),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a member and the fuzz targets, each named for atomos",
        files: &[
            (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n"),
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n",
            ),
            (
                "crates/atomos-b2-c/Cargo.toml",
                "[package]\nname = \"atomos-b2-c\"\n",
            ),
            (FUZZ, "[package]\nname = \"atomos-fuzz\"\n"),
        ],
        links: &[],
    }],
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
    paragraph: "§5d.1",
    holds: "every dependency versioned once, in the root manifest, and the fuzz targets' lock at the workspace's versions",
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[LOCK, "crates/", "fuzz/Cargo.lock", FUZZ],
    check: once,
    breakers: &[
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "no fuzz manifest to read",
            files: &[(LOCK, LOCK_SYN_201)],
            links: &[],
        },
        Case {
            name: "no fuzz lock beside the fuzz manifest",
            files: &[(LOCK, LOCK_SYN_201), FUZZ_MANIFEST],
            links: &[],
        },
        Case {
            name: "a lock Cargo does not write",
            files: &[
                (LOCK, "[[package]\n"),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
        },
    ],
    passers: &[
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
    ],
};

// ---------------------------------------------------------------------
// §5d rule 2: a member manifest's shape.
// ---------------------------------------------------------------------

/// The id of the rule of §5d rule 2 (decision 0279).
pub(crate) const SHAPE: &str = "C-MANIFEST-1";

/// The headers of a TOML text, each as it is written between its
/// brackets -- `package`, `[bin]` for `[[bin]]` -- with its line.
pub(crate) fn headers(text: &str) -> Vec<(String, usize)> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim_end();
            let inner = line.strip_prefix('[')?.strip_suffix(']')?;
            let header = if let Some(array) = inner.strip_prefix('[') {
                format!("[{}]", array.strip_suffix(']')?)
            } else {
                inner.to_owned()
            };
            let lawful = header.trim_start_matches('[').trim_end_matches(']');
            (!lawful.is_empty() && !lawful.contains(['[', ']'])).then_some((header, index + 1))
        })
        .collect()
}

/// The sections of `manifest`, whose package is `name` and whose text is
/// `text`, held to §5d rule 2's order; what breaks it pushed to `found`.
fn sections(manifest: &str, name: &str, text: &str, found: &mut Vec<Finding>) {
    let mut rank: Option<usize> = None;
    for (header, line) in headers(text) {
        match SECTIONS.iter().position(|section| *section == header) {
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
        for table in DEPENDENCY_TABLES {
            let names: Vec<&String> = read
                .get(table)
                .and_then(toml::Value::as_table)
                .map_or_else(Vec::new, |table| table.keys().collect());
            for pair in names.windows(2) {
                if pair[1] < pair[0] {
                    found.push(finding(
                        manifest,
                        0,
                        SHAPE,
                        format!(
                            "[{table}] lists {} after {}, out of order",
                            pair[1], pair[0]
                        ),
                    ));
                }
            }
        }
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
    paragraph: "§5d.2",
    holds: "a member manifest has its sections in one order, inherits publish, says its row's sentence, lists its dependencies by name, and a program an image carries or a command line installed depends on atomos-version, or links atomos-desktop-kit and its main reaches the kit's program::application",
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, "crates/"],
    check: shape,
    breakers: &[
        Case {
            name: "a description that is not the table's sentence",
            files: &[
                SENTENCE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\ndescription = \"Another\"\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "no description where the table has a sentence",
            files: &[
                SENTENCE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\npublish.workspace = true\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "publish not inherited",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish = false\n",
            )],
            links: &[],
        },
        Case {
            name: "dependencies out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\nbeta = { workspace = true }\nalpha = { workspace = true }\n",
            )],
            links: &[],
        },
        Case {
            name: "a section §5d rule 2 does not name",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[badges]\n",
            )],
            links: &[],
        },
        Case {
            name: "the Debian package's section in another crate",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n",
            )],
            links: &[],
        },
        Case {
            name: "a program an image carries without atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nrole = \"app\"\n\n[dependencies]\nalpha = { workspace = true }\n",
            )],
            links: &[],
        },
        Case {
            name: "a command line installed without atomos-version",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[package.metadata.atomos]\nhost = \"command-line\"\n",
            )],
            links: &[],
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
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
        },
        Case {
            name: "the program's facts after its dependencies",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[dependencies]\natomos-version = { workspace = true }\n\n[package.metadata.atomos]\nrole = \"app\"\n",
            )],
            links: &[],
        },
        Case {
            name: "the domain's declaration after the Debian package",
            files: &[(
                "crates/atomos-cli/Cargo.toml",
                "[package]\nname = \"atomos-cli\"\npublish.workspace = true\n\n[package.metadata.deb]\nassets = []\n\n[package.metadata.atomos]\ndomain = \"cli\"\n",
            )],
            links: &[],
        },
        Case {
            name: "sections out of order",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\npublish.workspace = true\n\n[lints]\nworkspace = true\n\n[dependencies]\n",
            )],
            links: &[],
        },
    ],
    passers: &[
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
    ],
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

/// The `[workspace.dependencies]` of a manifest, if it has them.
pub(crate) fn workspace_dependencies(manifest: &toml::Table) -> Option<&toml::Table> {
    manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table)
}

/// The package a dependency's `entry` names in its `package`, where it
/// names one that is not empty.
fn renamed(entry: &toml::Value) -> Option<&str> {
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
mod tests {
    use proptest::prelude::*;

    use super::{
        CRATE_TABLE, MANIFEST_SHAPE, ROOT, Reached, WORKSPACE_NAMES, WORKSPACE_VERSIONS,
        compatibility, crate_directories, crate_manifests, headers, makes_the_kits_application,
        matches, names, row, toml_of,
    };
    use crate::{Tree, syntax};

    /// Verifies: REQ-CI-42 (the oneparse block). Technique: state-based, by
    /// the test build's count of the readings. Oracle: invariant -- in a
    /// run, a TOML document every rule reads is parsed once, and one that
    /// is no TOML is said for each rule that reads it, at the line where
    /// the reading stopped.
    #[test]
    fn a_run_parses_each_toml_document_once() {
        let mut tree = Tree::new();
        tree.insert("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        tree.insert("broken.toml", "[a]\nb = 1\nc = = 2\n");
        let alone = toml_of(&tree, "Cargo.toml", "C-ONE-1").expect("TOML");
        let _ = syntax::readings();
        let (first, second, refused) = syntax::memoised(&tree, syntax::Ending::Freed, || {
            (
                toml_of(&tree, "Cargo.toml", "C-ONE-1").expect("TOML"),
                toml_of(&tree, "Cargo.toml", "C-TWO-1").expect("TOML"),
                [
                    toml_of(&tree, "broken.toml", "C-ONE-1").expect_err("no TOML"),
                    toml_of(&tree, "broken.toml", "C-TWO-1").expect_err("no TOML"),
                ],
            )
        });
        let parsed: Vec<(String, usize)> = syntax::readings()
            .into_iter()
            .filter(|((_, kind), _)| kind.contains("toml::"))
            .map(|((path, _), count)| (path, count))
            .collect();
        assert_eq!(
            parsed,
            [("Cargo.toml".to_owned(), 1), ("broken.toml".to_owned(), 1)]
        );
        assert_eq!((&first, &second), (&alone, &alone));
        assert_eq!(
            refused
                .iter()
                .map(|found| (found.rule, found.line))
                .collect::<Vec<_>>(),
            [("C-ONE-1", 3), ("C-TWO-1", 3)]
        );
        assert_eq!(refused[0].message, refused[1].message);
    }

    /// Verifies: roadmap M3.82. Technique: partition (a flat crate, a
    /// crate under a flat domain, under a group of crates and under a
    /// component; a fixture's manifest under a crate's tests; a manifest
    /// outside the crates). Oracle: specification (a crate's manifest is
    /// directly in its directory, which is its place and its folder).
    /// The crates' manifests and directories are read alike before the
    /// move and after it, a fixture's manifest no crate's.
    #[test]
    fn the_crates_are_found_by_their_manifests_in_either_tree() {
        let mut tree = Tree::new();
        for path in [
            "Cargo.toml",
            "crates/atomos-a/Cargo.toml",
            "crates/atomos-a/tests/fixtures/x/Cargo.toml",
            "crates/foundation/atomos-b/Cargo.toml",
            "crates/desktop/libraries/atomos-c/Cargo.toml",
            "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
            "crates/desktop/apps/clocks/atomos-d/src/lib.rs",
            "fuzz/Cargo.toml",
        ] {
            tree.insert(path, "");
        }
        assert_eq!(
            crate_manifests(&tree),
            [
                "crates/atomos-a/Cargo.toml",
                "crates/desktop/apps/clocks/atomos-d/Cargo.toml",
                "crates/desktop/libraries/atomos-c/Cargo.toml",
                "crates/foundation/atomos-b/Cargo.toml",
            ]
        );
        let directories: Vec<(&str, &str)> = crate_directories(&tree).into_iter().collect();
        assert_eq!(
            directories,
            [
                ("atomos-a", "crates/atomos-a"),
                ("atomos-b", "crates/foundation/atomos-b"),
                ("atomos-c", "crates/desktop/libraries/atomos-c"),
                ("atomos-d", "crates/desktop/apps/clocks/atomos-d"),
            ]
        );
    }

    /// How far the start of a member reaches toward the kit's application:
    /// its manifest's tables `tables` after `[package]`, and its files
    /// `files`, each a path below the member and its text.
    fn reached(tables: &str, files: &[(&str, &str)]) -> Reached {
        let manifest = format!("[package]\nname = \"atomos-a\"\n{tables}");
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/Cargo.toml", manifest.clone());
        for (path, text) in files {
            tree.insert(format!("crates/atomos-a/{path}"), *text);
        }
        let read: toml::Table = manifest.parse().expect("a manifest");
        makes_the_kits_application(&tree, "crates/atomos-a/Cargo.toml", &read)
    }

    /// A module of the member's library that declares the kit's program as
    /// `program` declares it, and whose `run` does `body`.
    fn module(program: &str, body: &str) -> String {
        format!("{program}\n\npub fn run() -> glib::ExitCode {{\n    {body}\n}}\n")
    }

    /// The kit's program, written out by the kit's path.
    const WRITTEN_OUT: &str =
        "pub static PROGRAM: atomos_desktop_kit::program::Program = Program {};";

    #[test]
    fn a_program_s_start_is_followed_by_its_library_s_name_and_each_program_it_builds() {
        // Partition of where the programs and the library's name come
        // from: `[lib]`'s name and `[[bin]]`'s paths, read; an item before
        // `main`; the kit's program and application by the kit's whole
        // path. Oracle: the kit's call is reached.
        let made = module(
            WRITTEN_OUT,
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        );
        assert_eq!(
            reached(
                "\n[lib]\nname = \"alib\"\n\n[[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n",
                &[
                    (
                        "src/one.rs",
                        "use std::process;\n\nfn main() -> glib::ExitCode {\n    alib::made::run()\n}\n",
                    ),
                    ("src/made.rs", &made),
                ],
            ),
            Reached::Kit
        );
        // A second program, whose file is not there, is not followed: the
        // member's start is not read as the kit's.
        assert_eq!(
            reached(
                "\n[lib]\nname = \"alib\"\n\n[[bin]]\nname = \"one\"\npath = \"src/one.rs\"\n\n[[bin]]\nname = \"two\"\npath = \"src/two.rs\"\n",
                &[
                    (
                        "src/one.rs",
                        "fn main() -> glib::ExitCode {\n    alib::made::run()\n}\n",
                    ),
                    ("src/made.rs", &made),
                ],
            ),
            Reached::Not
        );
    }

    #[test]
    fn a_main_that_ends_in_no_call_of_a_library_s_module_reaches_nothing() {
        // Partition of the ends of `main` the rule does not follow: a
        // method's call, a call of no path, a function of one name alone,
        // another crate's, the library's own root, and a module that has
        // no function of the name. Oracle: none reaches the kit, though
        // the module would.
        let made = module(
            WRITTEN_OUT,
            "atomos_desktop_kit::program::application(&PROGRAM, flags())",
        );
        for ends in [
            "PROGRAM.run()",
            "(atomos_a::made::run)()",
            "run()",
            "other::made::run()",
            "atomos_a::run()",
            "atomos_a::made::absent()",
        ] {
            let main = format!("fn main() -> glib::ExitCode {{\n    {ends}\n}}\n");
            assert_eq!(
                reached("", &[("src/main.rs", &main), ("src/made.rs", &made)]),
                Reached::Not,
                "{ends}"
            );
        }
    }

    #[test]
    fn a_call_of_application_counts_only_with_the_kit_s_static_by_the_kit_s_path() {
        // Partition of what a call named `application` holds: a module
        // three deep that is not the kit's; a static handed by value; a
        // reference to no static's name; a static whose type is a
        // reference; one whose `Program` is written out by another
        // module's path; a static of `Program` that no `use` brings in;
        // one a glob brings in; a call of no path in the body. Oracle:
        // none is the kit's call.
        let main = "fn main() -> glib::ExitCode {\n    atomos_a::made::run()\n}\n";
        for (program, body) in [
            (
                WRITTEN_OUT,
                "other::kit::program::application(&PROGRAM, flags())",
            ),
            (
                WRITTEN_OUT,
                "atomos_desktop_kit::program::application(PROGRAM, flags())",
            ),
            (
                WRITTEN_OUT,
                "atomos_desktop_kit::program::application(&program(), flags())",
            ),
            (
                "pub static PROGRAM: &atomos_desktop_kit::program::Program = &Program {};",
                "atomos_desktop_kit::program::application(&PROGRAM, flags())",
            ),
            (
                "pub static PROGRAM: other::program::Program = Program {};",
                "atomos_desktop_kit::program::application(&PROGRAM, flags())",
            ),
            (
                "pub static PROGRAM: Program = Program {};",
                "atomos_desktop_kit::program::application(&PROGRAM, flags())",
            ),
            (
                "use atomos_desktop_kit::program::*;\n\npub static PROGRAM: Program = Program {};",
                "atomos_desktop_kit::program::application(&PROGRAM, flags())",
            ),
            (WRITTEN_OUT, "(make)(&PROGRAM)"),
        ] {
            assert_eq!(
                reached(
                    "",
                    &[
                        ("src/main.rs", main),
                        ("src/made.rs", &module(program, body))
                    ]
                ),
                Reached::Not,
                "{program} {body}"
            );
        }
    }

    #[test]
    fn a_start_followed_to_its_bound_that_calls_nothing_more_reaches_nothing() {
        // Boundary: the last function the rule follows calls no function
        // of its own -- the rule has read all, and the program does not
        // reach the kit (`Not`), where one that calls more is `Limit`.
        let chain = "pub fn run() -> glib::ExitCode {\n    one()\n}\n\nfn one() {\n    two()\n}\n\nfn two() {\n    three()\n}\n\nfn three() {\n    four()\n}\n\nfn four() {\n    std::process::exit(0)\n}\n";
        assert_eq!(
            reached(
                "",
                &[
                    (
                        "src/main.rs",
                        "fn main() -> glib::ExitCode {\n    atomos_a::made::run()\n}\n"
                    ),
                    ("src/made.rs", chain),
                ]
            ),
            Reached::Not
        );
    }

    #[test]
    fn a_manifest_that_is_no_toml_is_one_finding_of_section_five() {
        // One finding per cause: §5 reads every member's manifest and says
        // one that is no TOML; §5d.1, §5d.2, C-WORKSPACE-1 and C-DEPS-1
        // pass over it. Oracle: each rule's first passing tree, a broken
        // member added.
        for rule in [
            WORKSPACE_VERSIONS,
            MANIFEST_SHAPE,
            WORKSPACE_NAMES,
            crate::dependencies::RULE,
        ] {
            let mut tree: Tree = rule.passers[0].tree();
            tree.insert("crates/atomos-broken/Cargo.toml", "[package\n");
            let found = (rule.check)(&tree);
            assert_eq!(found, Vec::new(), "{}", rule.id);
        }
    }

    #[test]
    fn a_fuzz_lock_beside_no_workspace_lock_is_one_finding() {
        // Boundary: the fuzz targets' lock there, the workspace's not.
        // Oracle: §10 -- a place a check reads that is not there fails it.
        let mut tree = Tree::new();
        tree.insert(super::FUZZ_MANIFEST.0, super::FUZZ_MANIFEST.1);
        tree.insert(super::FUZZ_LOCK, super::LOCK_SYN_201);
        let found = super::fuzz_lock(&tree);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path, super::LOCK);
        assert_eq!(found[0].message, "Cargo.lock is not there");
    }

    #[test]
    fn a_root_manifest_that_is_no_toml_is_said_by_section_five_alone() {
        // One finding per cause: a root manifest that is no TOML is §5's
        // finding; C-WORKSPACE-1 and C-DEPS-1, which read the members it
        // names, say nothing. Oracle: each rule's first passing tree, the
        // root broken.
        for rule in [WORKSPACE_NAMES, crate::dependencies::RULE] {
            let mut tree: Tree = rule.passers[0].tree();
            tree.insert(ROOT, "[workspace\n");
            let found = (rule.check)(&tree);
            assert_eq!(found, Vec::new(), "{}", rule.paragraph);
        }
    }

    #[test]
    fn a_member_of_no_atomos_name_is_said_by_c_workspace_1_alone() {
        // One finding per cause: §5's table has no row for a name it
        // cannot carry; C-WORKSPACE-1 says the name. Oracle: the table's
        // passing tree with a member named outside atomos.
        let mut tree: Tree = CRATE_TABLE.passers[0].tree();
        let root = String::from_utf8_lossy(tree.file(ROOT).expect("a root"))
            .replace("members = [", "members = [\"crates/other\", ");
        tree.insert(ROOT, root.as_bytes());
        tree.insert("crates/other/Cargo.toml", "[package]\nname = \"other\"\n");
        assert_eq!((CRATE_TABLE.check)(&tree), Vec::new());
        let named = (WORKSPACE_NAMES.check)(&tree);
        assert_eq!(named.len(), 1, "{named:?}");
    }

    #[test]
    fn a_row_has_one_shape() {
        // Partition: a row; a row without its closing bar; a name that is
        // no atomos crate's; an empty word in the name.
        assert_eq!(
            row("| `atomos-a-b2` | It does | this |"),
            Some(("atomos-a-b2", "It does | this"))
        );
        assert_eq!(row("| `atomos-a` | Two"), None);
        assert_eq!(row("| `serde` | Two |"), None);
        assert_eq!(row("| `atomos--a` | Two |"), None);
        assert_eq!(row("| `atomos-A` | Two |"), None);
        assert_eq!(row("| `atomos-a` |"), None);
    }

    #[test]
    fn compatible_versions_are_cargo_s() {
        // Boundary: the major, the minor below 1.0, the patch below 0.1, as
        // the Cargo book's SemVer compatibility says.
        assert_eq!(compatibility("2.0.1"), compatibility("2.9.0"));
        assert_ne!(compatibility("0.4.1"), compatibility("0.5.0"));
        assert_eq!(compatibility("0.4.1"), compatibility("0.4.9"));
        assert_ne!(compatibility("0.0.1"), compatibility("0.0.2"));
        assert_eq!(compatibility("1.2.3+spec-1.1.0"), compatibility("1.0.0"));
        assert_eq!(compatibility("1.2"), None);
        assert_eq!(compatibility("x.1.2"), None);
        assert_eq!(compatibility("1.2.x"), None);
    }

    #[test]
    fn headers_are_read_as_toml_writes_them() {
        assert_eq!(
            headers("[package]\nname = 1\n[[bin]]\n[ lints ]x\n[]\n[a]]\n"),
            [
                ("package".to_owned(), 1),
                ("[bin]".to_owned(), 3),
                ("a]".to_owned(), 6)
            ]
        );
    }

    #[test]
    fn a_pattern_matches_one_directory_s_name() {
        assert!(matches("atomos-*", "atomos-a"));
        assert!(matches("*", ""));
        assert!(matches("a*b*c", "aXbYc"));
        assert!(!matches("a*b", "ac"));
        assert!(!matches("x", "y"));
        // Back to the last star: a first cut that fails is not the end.
        assert!(matches("a*ab", "aaab"));
        assert!(!matches("a*b*", "aaa"));
        // Many stars, a name that never matches: answered, not searched.
        let stars = "*a".repeat(40);
        assert!(!matches(&stars, &"a".repeat(39)));
    }

    #[test]
    fn a_word_is_named_with_no_word_beside_it() {
        assert!(names("uses syn.", "syn"));
        assert!(names("syn", "syn"));
        assert!(!names("synapse", "syn"));
        assert!(!names("my-syn", "syn"));
        assert!(names("my syn and synapse", "syn"));
    }

    /// What each breaker must be found for, by the rule's id and the
    /// breaker's name: where `ci/legacy.sh` had a breaker of the same
    /// tree, the words its BREAKERS row expected, so that the port finds
    /// what the script found (decision 0200's differential).
    const EXPECTED: &[(&str, &str, &str)] = &[
        (
            "C-CRATES-1",
            "a member without its row",
            "atomos-beta, a member of the workspace (crates/atomos-beta), has no row in the table of §5",
        ),
        (
            "C-CRATES-1",
            "a row of no member",
            "the table of §5 has a row for atomos-gamma, which is no member of the workspace",
        ),
        (
            "C-CRATES-1",
            "a member's row twice",
            "the table of §5 has 2 rows for atomos-alpha",
        ),
        (
            "C-CRATES-1",
            "a crate under crates/ that is no member",
            "crates/atomos-gamma holds a crate that is no member of the workspace",
        ),
        (
            "C-CRATES-1",
            "a member renamed in its manifest",
            "atomos-beta-renamed, a member of the workspace (crates/atomos-beta), has no row in the table of §5",
        ),
        (
            "C-CRATES-1",
            "a line of the table in another shape",
            "a line of the table of §5 is no row of the form",
        ),
        (
            "C-CRATES-1",
            "a member that holds no manifest",
            "the workspace names the member crates/atomos-beta, which holds no Cargo.toml",
        ),
        (
            "C-CRATES-1",
            "the table moved out of §5",
            "CONTRIBUTING.md has no §5, whose table lists every crate",
        ),
        (
            "C-CRATES-1",
            "no book at all",
            "CONTRIBUTING.md is not there",
        ),
        (
            "C-CRATES-1",
            "a root manifest that is no TOML",
            "Cargo.toml is no TOML",
        ),
        (
            "C-CRATES-1",
            "a member's manifest that names no package",
            "crates/atomos-beta/Cargo.toml names no package",
        ),
        (
            "C-CRATES-1",
            "a member's manifest that is no TOML",
            "crates/atomos-beta/Cargo.toml is no TOML",
        ),
        (
            "C-CRATES-1",
            "a pattern of members that names no directory",
            "the workspace names the member tools/*, which holds no Cargo.toml",
        ),
        (
            "C-CRATES-2",
            "an edge the table does not permit, renamed by the workspace",
            "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
        ),
        (
            "C-CRATES-2",
            "an edge of a build script the table does not permit",
            "atomos-gettext depends on atomos-textdomain, which §5 does not permit (a build \
             dependency)",
        ),
        (
            "C-CRATES-2",
            "an edge declared for a target alone, which the shell's parser let through (D6)",
            "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
        ),
        (
            "C-CRATES-2",
            "an edge renamed in the crate's own manifest, which the shell's parser let through \
             (D6)",
            "atomos-gettext depends on atomos-textdomain, which §5 does not permit",
        ),
        (
            "C-CRATES-2",
            "the harness and the revision linked by a build",
            "atomos-a depends on atomos-testkit, which §5 does not permit",
        ),
        (
            "C-CRATES-2",
            "a member that is no row, a row that is no member, a row twice and a line that is no \
             row",
            "names atomos-gone, which is no member of the workspace",
        ),
        (
            "C-CRATES-2",
            "the table moved away",
            "is not in the index, so nothing says which way the crates may depend",
        ),
        (
            "C-CRATES-2",
            "a crate that links the login daemon's binding of Linux-PAM, which its row permits",
            "atomos-keyring depends on atomos-pam (a normal dependency), whose library \
             atomos-login alone links, whatever a row permits",
        ),
        (
            "C-CRATES-2",
            "a table whose header declares other columns",
            "declares the columns `crate [uses:] why`, where its reader reads `crate [links:] \
             [unreached:] why`",
        ),
        (
            "C-CRATES-2",
            "the configuration reaching a program's loader through the program's crate, which its \
             row says it never reaches",
            "atomos-config reaches atomos-ingress through atomos-config -> atomos-lease-names -> \
             atomos-ingress, which its row says no build of it reaches",
        ),
        (
            "C-CRATES-2",
            "a row that says its crate never reaches a crate that is no member",
            "says atomos-config never reaches atomos-ingres, which is no member of the workspace",
        ),
        (
            "C-CRATES-2",
            "a row of a crate that is no member, saying what its builds never reach",
            "names atomos-gone, which is no member of the workspace",
        ),
        (
            "C-DEPS-3",
            "a crate that links a program's library in its build",
            "atomos-a links the library of the program atomos-b (a normal dependency)",
        ),
        (
            "C-DEPS-3",
            "a program's library linked by its build script alone",
            "atomos-a links the library of the program atomos-b (a build dependency)",
        ),
        (
            "C-DEPS-3",
            "a program's library linked for a target alone",
            "atomos-a links the library of the program atomos-b (a normal dependency)",
        ),
        (
            "C-DEPS-3",
            "a program's library linked under another name",
            "atomos-a links the library of the program atomos-b (a normal dependency)",
        ),
        (
            "C-DEPS-3",
            "a program's library linked by another crate's tests alone",
            "atomos-a links the library of the program atomos-b (a development dependency)",
        ),
        (
            "C-DEPS-3",
            "a debt whose edge is gone",
            "lists atomos-a linking atomos-b, which none of its targets does now",
        ),
        (
            "C-DEPS-3",
            "the list moved away",
            "is no file of the tree, and the rule reads its exceptions there",
        ),
        (
            "C-CRATES-4",
            "the cache epochs' crate linked by a crate a shipped program links, renamed by the \
             workspace",
            "atomos-engine links atomos-epoch under [dependencies], and a release ships it",
        ),
        (
            "C-CRATES-4",
            "the reader of the workspace linked by a target's dependencies",
            "(atomos-cli -> atomos-engine -> atomos-cargo-workspace)",
        ),
        (
            "C-CRATES-4",
            "TOML's reading linked by a crate a shipped program links",
            "atomos-engine links toml under [dependencies], and a release ships it",
        ),
        (
            "C-CRATES-4",
            "a release set that is not there",
            "is not in the index, so nothing says which programs a release ships",
        ),
        (
            "C-CRATES-5",
            "a crate of the product reached through a leaf's build script",
            "atomos-leaf links atomos-product (atomos-xtask -> atomos-ci -> atomos-leaf -> atomos-product)",
        ),
        (
            "C-CRATES-5",
            "a crate of crates.io the driver links beyond its row",
            "atomos-ci links regex (atomos-xtask -> atomos-ci -> regex)",
        ),
        (
            "C-CRATES-5",
            "a link a row lists that its crate does not make",
            "lists thiserror in the Links of atomos-ci",
        ),
        (
            "C-CRATES-5",
            "a row of a crate the driver starts rather than links",
            "has a row for atomos-product, which no build of the CI's driver links",
        ),
        (
            "C-CRATES-5",
            "a crate the driver links that has no row",
            "has no row for atomos-leaf, which the CI's driver links",
        ),
        (
            "C-CRATES-5",
            "the decision without its table",
            "so nothing says which crates the CI's driver links",
        ),
        (
            "C-CRATES-5",
            "the decision moved away",
            "is not in the index, so nothing says which crates the CI's driver links",
        ),
        (
            "C-CRATES-5",
            "the entry the table names gone from the workspace",
            "its one entry, and the workspace has no such member",
        ),
        (
            "C-DEPS-2",
            "a member's dependency with a version of its own",
            "[dependencies] syn is written \"2\", not { workspace = true }",
        ),
        (
            "C-DEPS-2",
            "a dependency inherited with a path of its own",
            "[dev-dependencies] syn inherits from the workspace and names its own source as well",
        ),
        (
            "C-DEPS-2",
            "the fuzz lock a compatible version behind",
            "fuzz/Cargo.lock resolves syn 2.0.0, and the workspace's lock 2.0.1",
        ),
        (
            "C-DEPS-2",
            "no fuzz manifest to read",
            "fuzz/Cargo.toml is not there",
        ),
        (
            "C-DEPS-2",
            "no fuzz lock beside the fuzz manifest",
            "fuzz/Cargo.lock is missing",
        ),
        (
            "C-DEPS-2",
            "a lock Cargo does not write",
            "Cargo.lock is no lock Cargo writes",
        ),
        (
            "C-MANIFEST-1",
            "a description that is not the table's sentence",
            "the description \"Another\" is not the sentence of the table of §5, \"One\"",
        ),
        (
            "C-MANIFEST-1",
            "no description where the table has a sentence",
            "the description \"\" is not the sentence of the table of §5, \"One\"",
        ),
        (
            "C-MANIFEST-1",
            "publish not inherited",
            "publish is not inherited from [workspace.package]",
        ),
        (
            "C-MANIFEST-1",
            "dependencies out of order",
            "[dependencies] lists alpha after beta, out of order",
        ),
        (
            "C-MANIFEST-1",
            "a section §5d rule 2 does not name",
            "[badges] is not one of the sections §5d rule 2 names",
        ),
        (
            "C-MANIFEST-1",
            "the Debian package's section in another crate",
            "[package.metadata.deb] is the Debian package, and that is atomos-cli alone",
        ),
        (
            "C-MANIFEST-1",
            "a program an image carries without atomos-version",
            "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application",
        ),
        (
            "C-MANIFEST-1",
            "a command line installed without atomos-version",
            "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version, its answer to --version, nor links atomos-desktop-kit and makes its application by the kit's program::application",
        ),
        (
            "C-MANIFEST-1",
            "a program linking the kit whose main is its own",
            "atomos-a builds a program an image carries or a command line installed, and neither depends on atomos-version",
        ),
        (
            "C-MANIFEST-1",
            "a program linking the kit whose application is another module's",
            "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        ),
        (
            "C-MANIFEST-1",
            "a program whose kit's application is made in a function its start never calls",
            "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        ),
        (
            "C-MANIFEST-1",
            "a program whose start reaches the kit's application past the calls the rule follows",
            "its start was followed through 4 functions of its own without reaching the kit's program::application, and calls more: the rule follows no further",
        ),
        (
            "C-MANIFEST-1",
            "a program run by the kit's Program whose application is its own",
            "nor links atomos-desktop-kit and makes its application by the kit's program::application, which answers by it (decision 0068)",
        ),
        (
            "C-MANIFEST-1",
            "the program's facts after its dependencies",
            "[package.metadata.atomos] comes after [dependencies]",
        ),
        (
            "C-MANIFEST-1",
            "sections out of order",
            "[dependencies] comes after [lints]",
        ),
        (
            "C-MANIFEST-1",
            "the domain's declaration after the Debian package",
            "[package.metadata.atomos] comes after [package.metadata.deb]",
        ),
        (
            "C-CRATES-3",
            "a member in its place's folder that declares it too",
            "atomos-alpha: its folder says its place",
        ),
        (
            "C-CRATES-3",
            "a member in a folder that is no place",
            "atomos-alpha: \"system\" is no domain of the table",
        ),
        (
            "C-CRATES-3",
            "a member in a place's folder named other than its package",
            "atomos-alpha: its folder \"alpha\" is not named as its package",
        ),
        (
            "C-CRATES-3",
            "a member that declares no domain",
            "atomos-beta: declares no domain",
        ),
        (
            "C-CRATES-3",
            "a declaration without its domain",
            "atomos-beta: declares no domain",
        ),
        (
            "C-CRATES-3",
            "a declaration that is no table",
            "[package.metadata.atomos] is no table",
        ),
        (
            "C-CRATES-3",
            "a declaration in dotted keys of [package]",
            "write it as the section [package.metadata.atomos]",
        ),
        (
            "C-CRATES-3",
            "a domain that is no string",
            "[package.metadata.atomos] domain is no string",
        ),
        (
            "C-CRATES-3",
            "a domain the table does not have",
            "\"system\" is no domain of the table",
        ),
        (
            "C-CRATES-3",
            "a group of a flat domain",
            "build holds its crates directly, in no group",
        ),
        (
            "C-CRATES-3",
            "a grouped domain without its group",
            "desktop holds groups, never a crate",
        ),
        (
            "C-CRATES-3",
            "a group its domain does not have",
            "\"shell\" is no group of desktop",
        ),
        (
            "C-CRATES-3",
            "a group of components without the component",
            "desktop/apps holds a folder per component",
        ),
        (
            "C-CRATES-3",
            "a component in a group of crates",
            "desktop/libraries holds its crates directly, in no component",
        ),
        (
            "C-CRATES-3",
            "a component named as a crate",
            "\"atomos-calculator\" is no component's name",
        ),
        (
            "C-CRATES-3",
            "a place deeper than a component",
            "goes deeper than a component",
        ),
        (
            "C-CRATES-3",
            "a new name that is no crate's",
            "renamed = \"Beta\" is no crate's name",
        ),
        (
            "C-CRATES-3",
            "a new name that is the crate's own",
            "renamed = \"atomos-beta\" is the crate's own name",
        ),
        (
            "C-CRATES-3",
            "two members named alike after the move",
            "atomos-alpha and atomos-beta are named atomos-alpha alike after the move",
        ),
        ("C-CRATES-3", "no root manifest", "Cargo.toml is not there"),
        (
            "C-WORKSPACE-1",
            "a member named for another",
            "helper is no name of atomos's",
        ),
        (
            "C-WORKSPACE-1",
            "a member's name with an empty word",
            "atomos--a is no name of atomos's",
        ),
        (
            "C-WORKSPACE-1",
            "the fuzz targets named for another",
            "fuzz is no name of atomos's",
        ),
        (
            "C-DEPS-1",
            "a direct dependency without a row",
            "x, a direct dependency of atomos-a, has no row",
        ),
        (
            "C-DEPS-1",
            "a row of no dependency",
            "z is judged, and no crate of the workspace",
        ),
        ("C-DEPS-1", "a dependency judged twice", "x is judged twice"),
        (
            "C-DEPS-1",
            "a judgement of another version than the lock's",
            "x is judged at 1 and the lock resolves 2.0.1",
        ),
        ("C-DEPS-1", "a standing removal", "x is judged `remove`"),
        ("C-DEPS-1", "a pain outside one to five", "x's pain is `6`"),
        (
            "C-DEPS-1",
            "a recommendation of no form",
            "x recommends `replace soon`",
        ),
        (
            "C-DEPS-1",
            "a row of work the roadmap does not hold",
            "x's recommendation names M9.99",
        ),
        (
            "C-DEPS-1",
            "a record that does not name the crate, and one not there",
            "x cites docs/decisions/0002-z.md, which does not name it",
        ),
        ("C-DEPS-1", "no list", "ci/dependencies.tsv is not there"),
        ("C-DEPS-1", "no lock", "Cargo.lock is not there"),
        (
            "C-DEPS-1",
            "a lock Cargo does not write",
            "Cargo.lock is no lock Cargo writes",
        ),
        (
            "C-DEPS-1",
            "a list of other columns",
            "ci/dependencies.tsv does not declare the columns the dependency tables read",
        ),
        (
            "C-DEPS-1",
            "a recommendation whose row is built",
            "x's recommendation names M1.1, which is built (90 %)",
        ),
        (
            "C-DEPS-1",
            "no decision record",
            "docs/decisions/ holds no record",
        ),
        (
            "C-DEPS-1",
            "a row no record in force decides",
            "x is decided by no record in force",
        ),
        // C-CRYPTO-1 and C-CRYPTO-2, the two fences ci/cryptography.py
        // held before them: each breaker by what its finding says.
        (
            "C-CRYPTO-1",
            "a second crate that inherits the binding",
            "atomos-vault depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "a crate's tests that bind it under another key",
            "atomos-vault depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "a target's dependency on the binding",
            "atomos-vault depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "the fuzz targets binding it",
            "atomos-fuzz depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "the policy without its binding",
            "atomos-cryptography does not depend on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "the auditor binding it beside the checker's handshake",
            "atomos-testd depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "the binding taken out while the policy still names it",
            "atomos-cryptography depends on atomos-openssl, which no manifest of the tree is",
        ),
        (
            "C-CRYPTO-1",
            "the binding renamed while the policy still names it",
            "atomos-cryptography depends on atomos-openssl, which no manifest of the tree is",
        ),
        (
            "C-CRYPTO-1",
            "a manifest that is no TOML",
            "crates/atomos-vault/Cargo.toml is no TOML",
        ),
        (
            "C-CRYPTO-1",
            "a root that is no TOML",
            "Cargo.toml is no TOML",
        ),
        (
            "C-CRYPTO-1",
            "the root's own package binding it",
            "atomos depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-1",
            "the fuzz targets inheriting it from their own workspace under another key",
            "atomos-fuzz depends on atomos-openssl",
        ),
        (
            "C-CRYPTO-2",
            "a crate enabling the feature in its dependency",
            "atomos-vault enables atomos-cryptography's feature `audit`",
        ),
        (
            "C-CRYPTO-2",
            "a crate inheriting the feature from the workspace's entry",
            "atomos-vault enables atomos-cryptography's feature `audit`",
        ),
        (
            "C-CRYPTO-2",
            "a crate enabling it by a feature of its own, under another key",
            "atomos-vault enables atomos-cryptography's feature `audit`",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming the module's path",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it in a group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it beside self in a group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate taking every item of tls in a group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate taking every item of tls",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming tls under another name",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming tls itself under another name in a group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it in a macro's body",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a fuzz target naming it",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it by raw identifiers",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it in a group within a group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a crate naming it after a group within the group",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "a macro naming it by its metavariable",
            "names atomos-cryptography's tls::audit",
        ),
        (
            "C-CRYPTO-2",
            "the policy turning it on by default",
            "atomos-cryptography's feature `default` turns on `audit`",
        ),
        (
            "C-CRYPTO-2",
            "the policy turning it on by another feature of its own",
            "atomos-cryptography's feature `checks` turns on `audit`",
        ),
        (
            "C-CRYPTO-2",
            "a Rust file no lexer reads",
            "is no Rust the rule can read",
        ),
        (
            "C-CRYPTO-3",
            "a build root that turns the feature on",
            "the build root workspace turns on atomos-cryptography's feature `harness`",
        ),
        (
            "C-CRYPTO-3",
            "a test's build that turns it on alone",
            "the build root workspace-tests turns on atomos-cryptography's feature `harness`",
        ),
        (
            "C-CRYPTO-3",
            "a member that turns on the ACME harness through a dependency's features",
            "the build root atomos-node turns on atomos-acme's feature `harness`",
        ),
        (
            "C-CRYPTO-3",
            "a member that turns on the recovery code's harness through a dependency's features",
            "the build root workspace turns on atomos-recovery's feature `harness`",
        ),
        (
            "C-CRYPTO-3",
            "a program's build that turns on a test's helper",
            "the build root workspace turns on atomos-config's feature `recommended`, which crates/atomos-config/Cargo.toml names `test-only`",
        ),
        (
            "C-CRYPTO-3",
            "a harness its crate fences in no list",
            "atomos-recovery's feature `harness` is in no `fuzzing-only`",
        ),
        (
            "C-CRYPTO-3",
            "a harness fenced for the tests alone",
            "atomos-acme's feature `harness` is in no `fuzzing-only`",
        ),
        (
            "C-CRYPTO-3",
            "a feature in no list",
            "atomos-vault's feature `fixed-key` stands in none of `fuzzing-only`, `test-only` and `shipped`",
        ),
        (
            "C-CRYPTO-3",
            "a feature in two lists",
            "atomos-config's feature `recommended` stands in both `test-only` and `shipped`",
        ),
        (
            "C-CRYPTO-3",
            "a fence named but the resolution not there",
            "crates/atomos-epoch/data/resolved-features.tsv is not there",
        ),
        (
            "C-CRYPTO-3",
            "a list of no feature of the crate's",
            "names `harnes`, no feature of its [features]",
        ),
        (
            "C-CRYPTO-3",
            "a list that is no list",
            "atomos-config's `test-only` is no list of the names of its features",
        ),
        (
            "C-CRYPTO-3",
            "a resolution not in its form",
            "is not in its form: line 2 is a file without its inputs line",
        ),
        (
            "C-ORIGIN-1",
            "a crate that declares a kind of no name the declaration has",
            "kind \"forked\" is none of own, adopted, ported, studied and generated",
        ),
        (
            "C-ORIGIN-1",
            "an ATTRIBUTION.md without a table",
            "has no table, not the head of the template",
        ),
        (
            "C-ORIGIN-1",
            "a head that lacks an upstream of the manifest",
            "the head lacks the manifest's upstream | mutter |",
        ),
        (
            "C-ORIGIN-1",
            "a crate that declares no origin",
            "declares no [package.metadata.atomos.origin]",
        ),
        (
            "C-ORIGIN-1",
            "a ported crate without its ATTRIBUTION.md",
            "crates/atomos-port/ATTRIBUTION.md is missing",
        ),
        (
            "C-ORIGIN-1",
            "a head that says another version than the manifest",
            "| 48.6 | 48.7 | GPL-2.0-or-later |, the manifest's upstream 1",
        ),
        (
            "C-ORIGIN-1",
            "an ATTRIBUTION.md whose first table is not the head",
            "has the columns Project | Licence, not the head of the template",
        ),
        (
            "C-ORIGIN-1",
            "a head with an upstream more than the manifest",
            "which the manifest declares no upstream of",
        ),
        (
            "C-ORIGIN-1",
            "an adopted crate's file of src/ in no line of its list",
            "lists no line of crates/atomos-a/src/new.rs",
        ),
        (
            "C-ORIGIN-1",
            "an adopted crate without a file list",
            "has no `## Files`",
        ),
        (
            "C-ORIGIN-1",
            "a file named both atomos's own and following an upstream file",
            "names src/lib.rs as own and as following an upstream file",
        ),
        (
            "C-ORIGIN-1",
            "a line of the file list out of its form",
            "is no line of the file list",
        ),
        (
            "C-ORIGIN-1",
            "a line naming a file the crate does not have, of an upstream it does not declare",
            "names src/gone.rs, which is no file of crates/atomos-a's src/",
        ),
        (
            "C-ORIGIN-1",
            "an upstream file kept and listed by no adopting crate",
            "keeps up's src/b.rs, which no adopting crate's ATTRIBUTION.md lists",
        ),
        (
            "C-ORIGIN-1",
            "an upstream file listed and not kept",
            "lists up:src/a.rs, which ci/adopted/up.sha256 does not keep",
        ),
        (
            "C-ORIGIN-1",
            "one upstream file listed by two crates",
            "lists up:src/a.rs, which crates/atomos-a/ATTRIBUTION.md lists too",
        ),
        (
            "C-ORIGIN-1",
            "one upstream declared two ways by the crates that adopt it",
            "one upstream, one declaration",
        ),
        (
            "C-ORIGIN-1",
            "an adopted upstream without its kept files",
            "ci/adopted/up.sha256 is missing",
        ),
        (
            "C-ORIGIN-1",
            "a kept file out of its form",
            "line 2 is no SHA-256, two spaces and a path",
        ),
        (
            "C-ORIGIN-1",
            "a kept file outside the upstream's root",
            "line 2 keeps ../b.rs, which is no file beneath the upstream's root",
        ),
        (
            "C-ORIGIN-1",
            "the kept files of an upstream no crate adopts",
            "is no upstream's record",
        ),
        (
            "C-ORIGIN-1",
            "an adopted crate without its ATTRIBUTION.md",
            "crates/atomos-a/ATTRIBUTION.md is missing: adopted code says where it comes from",
        ),
        (
            "C-ORIGIN-1",
            "an adopted upstream without its units",
            "ci/adopted/up.units is missing: every unit of up at the version followed",
        ),
        (
            "C-ORIGIN-1",
            "a unit neither followed nor said not taken",
            "up's src/d.rs is neither followed nor listed as not taken",
        ),
        (
            "C-ORIGIN-1",
            "a unit said not taken that holds a followed file",
            "lists up:src/a.rs as not taken, which holds a file ci/adopted/up.sha256 keeps",
        ),
        (
            "C-ORIGIN-1",
            "a unit said not taken that the upstream does not have",
            "lists up:src/gone/ as not taken, which is no unit of ci/adopted/up.units",
        ),
        (
            "C-ORIGIN-1",
            "a unit said not taken by two crates",
            "lists up:src/c/ as not taken, which crates/atomos-a/ATTRIBUTION.md lists too",
        ),
        (
            "C-ORIGIN-1",
            "a unit said not taken without a reason, of an upstream not declared",
            "is no line of what was not taken: `<upstream>:<unit>` -- why it was not taken",
        ),
        (
            "C-ORIGIN-1",
            "a kept file in no unit",
            "keeps up's src/b.rs, which no line of ci/adopted/up.units holds",
        ),
        (
            "C-ORIGIN-1",
            "a unit inside another",
            "line 4: src/c/d.rs lies in src/c/, and no unit lies in another",
        ),
        (
            "C-ORIGIN-1",
            "a unit outside the upstream's root beside kept files out of their form",
            "line 2 names ../b.rs, which is no unit beneath the upstream's root",
        ),
        (
            "C-ORIGIN-1",
            "the units of an upstream no crate adopts",
            "is no upstream's record: ci/adopted/ holds a <upstream>.sha256 and a <upstream>.units",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming the server half by its path",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming the server half by its re-export",
            "names wayland-backend's `server`",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming it in a group",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming it in a group within a group",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a crate taking every module by a glob",
            "names wayland-backend through a glob",
        ),
        (
            "C-ADOPTED-1",
            "a crate taking every module by a glob in a group",
            "names wayland-backend through a glob",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming the crate under another name",
            "names wayland-backend through an alias",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming the crate itself under another name in a group",
            "names wayland-backend through an alias",
        ),
        (
            "C-ADOPTED-1",
            "a crate binding the crate under another name",
            "names wayland-backend through an alias",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming it by raw identifiers",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a crate naming it in a macro's body",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a macro naming a module by its metavariable",
            "names wayland-backend through a macro's metavariable",
        ),
        (
            "C-ADOPTED-1",
            "a fuzz target naming it",
            "names wayland-backend's `rs`",
        ),
        (
            "C-ADOPTED-1",
            "a row of the table that no Rust names any longer",
            "lists wayland-backend's `smallvec`, which no Rust of the tree names any longer",
        ),
        (
            "C-ADOPTED-1",
            "a crate depending on the package under another key",
            "depends on wayland-backend under the key `backend`",
        ),
        (
            "C-ADOPTED-1",
            "a crate inheriting the package under the workspace's other key",
            "depends on wayland-backend under the key `backend`",
        ),
        (
            "C-ADOPTED-1",
            "the fuzz targets depending on it under another key",
            "depends on wayland-backend under the key `backend`",
        ),
        (
            "C-ADOPTED-1",
            "a manifest that is no TOML",
            "crates/atomos-a/Cargo.toml cannot be read",
        ),
        (
            "C-ADOPTED-1",
            "a Rust file that says the crate's name and no lexer reads",
            "is no Rust the rule can read",
        ),
        (
            "C-UNICODE-2",
            "ICU4X's glue to unicode-bidi turned on",
            "turns on the feature unicode_bidi of icu_properties",
        ),
        (
            "C-UNICODE-2",
            "a library of the text stack the list names not",
            "names not icu_properties_data, which atomos-text is built or tested with",
        ),
        (
            "C-UNICODE-2",
            "a row of a library beneath no crate of the text stack",
            "names regex-syntax, which atomos-text is neither built nor tested with",
        ),
        (
            "C-UNICODE-2",
            "a library named twice",
            "names icu_properties_data a second time",
        ),
        (
            "C-UNICODE-2",
            "tables held by a test that is not there",
            "icu4x_agrees, which crates/atomos-text/tests/character_database.rs holds not",
        ),
        (
            "C-UNICODE-2",
            "a library of unreached tables a crate is built with",
            "builds with harfrust, whose tables ci/unicode-libraries.tsv says",
        ),
        (
            "C-UNICODE-2",
            "rows that are none: a library of tables held by no test, one without that \
             names one, a kind of no meaning, a row of three columns",
            "is no row: the package, a tab, none or tables",
        ),
        (
            "C-UNICODE-2",
            "a lock that is no lock",
            "Cargo.lock is no lock Cargo writes",
        ),
        (
            "C-UNICODE-2",
            "a crate's manifest that is no TOML",
            "crates/atomos-text/Cargo.toml is no TOML",
        ),
    ];

    #[test]
    fn every_breaker_is_found_for_its_own_reason() {
        // Oracle: the failure each breaker was written to cause, as the
        // script's breakers named it; every breaker of the deps rules has
        // its row, and its row's words are among what it is found for.
        let mut named = 0;
        for rule in &crate::of(crate::Set::Deps) {
            for breaker in rule.breakers {
                // A breaker of no row finds no words, and fails here.
                let words = EXPECTED
                    .iter()
                    .find(|(id, name, _)| *id == rule.id && *name == breaker.name)
                    .map_or("", |(_, _, words)| words);
                assert!(
                    !words.is_empty(),
                    "{}: '{}' has no expected finding",
                    rule.id,
                    breaker.name
                );
                let found = (rule.check)(&breaker.tree());
                assert!(
                    found.iter().any(|finding| finding.message.contains(words)),
                    "{}: '{}' is not found for '{words}': {found:?}",
                    rule.id,
                    breaker.name,
                );
                named += 1;
            }
        }
        assert_eq!(
            named,
            EXPECTED.len(),
            "every expected finding is a breaker's"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn compatibility_is_an_equivalence_of_shaped_versions(
            major in 0u64..3, minor in 0u64..3, patch in 0u64..3,
            other_minor in 0u64..3, other_patch in 0u64..3,
        ) {
            // Metamorphic: within the same major above 0, any minor and
            // patch are compatible; below it, the relation is the
            // leftmost non-zero part's.
            let one = compatibility(&format!("{major}.{minor}.{patch}"));
            let two = compatibility(&format!("{major}.{other_minor}.{other_patch}"));
            prop_assert!(one.is_some() && two.is_some());
            let expected = if major > 0 {
                true
            } else if minor > 0 || other_minor > 0 {
                minor == other_minor
            } else {
                patch == other_patch
            };
            prop_assert_eq!(one == two, expected);
        }
    }
}
