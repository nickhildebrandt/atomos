// SPDX-License-Identifier: Apache-2.0

//! The workspace's manifests, read as TOML from the tree a commit holds:
//! the table of crates (§5), every dependency from the workspace and the
//! fuzz targets' lock at the workspace's versions (§5d rule 1), a member
//! manifest's shape -- a program it builds answering `--version` with the
//! others -- (§5d rule 2), and a decision's paragraph for every direct
//! dependency (§4).
//!
//! The rules read what Cargo reads -- the manifests parsed as TOML, every
//! spelling the format allows -- and the table of §5 as CONTRIBUTING.md
//! writes it, a row of one shape ([`row`]). A member is what the root
//! manifest's `[workspace] members` names, a `*` in it one directory's
//! name; a crate is a directory under `crates/` holding a `Cargo.toml`.

use std::collections::{BTreeMap, BTreeSet};

use crate::domains::crate_name;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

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
/// (§5d rule 2): `[[bin]]` and `[[test]]` as their headers are read.
const SECTIONS: [&str; 10] = [
    "package",
    "package.metadata.atomos",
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

/// Whether `path` is a crate's manifest under `crates/`: one directory
/// down, as Cargo's own place for a member.
fn is_crate_manifest(path: &str) -> bool {
    path.strip_prefix("crates/")
        .and_then(|rest| rest.strip_suffix("/Cargo.toml"))
        .is_some_and(|directory| !directory.is_empty() && !directory.contains('/'))
}

/// Every crate's manifest under `crates/`, in the order of their paths.
pub(crate) fn crate_manifests(tree: &Tree) -> Vec<&str> {
    tree.under(&["crates/"])
        .map(|(path, _)| path)
        .filter(|path| is_crate_manifest(path))
        .collect()
}

/// Whether the directory name `name` matches `pattern`, a `*` in it any
/// run of characters.
fn matches(pattern: &str, name: &str) -> bool {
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
    // A member whose manifest cannot be read is said once, where it is:
    // what rests on its package's name -- whether its directory is a
    // member's, whether a row names it -- is not judged, so that one cause
    // is one finding.
    let unread: BTreeSet<String> = found
        .iter()
        .filter_map(|unread| unread.path.strip_suffix("/Cargo.toml"))
        .map(str::to_owned)
        .collect();
    let places: BTreeSet<&str> = members
        .values()
        .map(|member| member.directory.as_str())
        .collect();
    for manifest in crate_manifests(tree) {
        let place = manifest.trim_end_matches("/Cargo.toml");
        if !places.contains(place) && !unread.contains(place) {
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
    for (package, member) in &members {
        let place = &member.directory;
        if !counted.contains_key(package.as_str()) {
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
        if !members.contains_key(name) && !unread.contains(&format!("crates/{name}")) {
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
    statement: "the table of \u{a7}5 and the workspace's members are one list: a row a member, \
                every crate under crates/ a member",
    verifies: &[],
    // A table matched to the tree (measurement 0182).
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, ROOT, "crates/"],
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
                path: CONTRIBUTING,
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
                path: CONTRIBUTING,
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
                    path: CONTRIBUTING,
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
                    path: CONTRIBUTING,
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
                    path: ROOT,
                    line: 0,
                    says: "names the member crates/atomos-beta, which holds no Cargo.toml",
                },
                Expected {
                    path: CONTRIBUTING,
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
                path: CONTRIBUTING,
                line: 0,
                says: "whose table lists every crate",
            }]),
        },
        Breaker {
            name: "no book at all",
            files: &[WORKSPACE, ALPHA, BETA],
            links: &[],
            expects: Cases::of(&[Expected {
                path: CONTRIBUTING,
                line: 0,
                says: "CONTRIBUTING.md is not there",
            }]),
        },
        Breaker {
            name: "a root manifest that is no TOML",
            files: &[(ROOT, "[workspace\n"), ALPHA, BETA, LISTED],
            links: &[],
            expects: Cases::of(&[Expected {
                path: ROOT,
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
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 0,
                says: "names no package",
            }]),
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
            expects: Cases::of(&[Expected {
                path: "crates/atomos-beta/Cargo.toml",
                line: 1,
                says: "crates/atomos-beta/Cargo.toml is no TOML",
            }]),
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
                path: ROOT,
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

/// Every version of every package a lock resolves.
fn versions(lock: &toml::Table) -> BTreeMap<&str, BTreeSet<&str>> {
    let mut resolved: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for package in lock
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        if let (Some(name), Some(version)) = (
            package.get("name").and_then(toml::Value::as_str),
            package.get("version").and_then(toml::Value::as_str),
        ) {
            resolved.entry(name).or_default().insert(version);
        }
    }
    resolved
}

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
    let (workspace, fuzz) = match (toml_of(tree, LOCK, ONCE), toml_of(tree, FUZZ_LOCK, ONCE)) {
        (Ok(workspace), Ok(fuzz)) => (workspace, fuzz),
        (Err(unread), _) | (_, Err(unread)) => {
            found.push(unread);
            return found;
        }
    };
    let (workspace, fuzz) = (versions(&workspace), versions(&fuzz));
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
                path: FUZZ_LOCK,
                line: 0,
                says: "fuzz/Cargo.lock resolves syn 2.0.0, and the workspace's lock 2.0.1",
            }]),
        },
        Breaker {
            name: "no fuzz manifest to read",
            files: &[(LOCK, LOCK_SYN_201)],
            links: &[],
            expects: Cases::of(&[Expected {
                path: FUZZ,
                line: 0,
                says: "fuzz/Cargo.toml is not there",
            }]),
        },
        Breaker {
            name: "no fuzz lock beside the fuzz manifest",
            files: &[(LOCK, LOCK_SYN_201), FUZZ_MANIFEST],
            links: &[],
            expects: Cases::of(&[Expected {
                path: FUZZ_LOCK,
                line: 0,
                says: "fuzz/Cargo.lock is missing",
            }]),
        },
        Breaker {
            name: "a lock that is no TOML",
            files: &[
                (LOCK, "[[package]\n"),
                FUZZ_MANIFEST,
                (FUZZ_LOCK, LOCK_SYN_201),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: LOCK,
                line: 1,
                says: "Cargo.lock is no TOML",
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
const SHAPE: &str = "C-MANIFEST-1";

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

/// The crate that answers `--version` for every program (decision 0068).
const VERSION: &str = "atomos-version";

/// Whether the facts of `manifest`'s program -- its
/// `[package.metadata.atomos]` -- say it is one an image may carry (a
/// `role`) or one installed as a command line, and so one that answers
/// `--version` by [`VERSION`]: not a tool of the workspace's own.
fn answers_its_version(manifest: &toml::Table) -> bool {
    let facts = manifest
        .get("package")
        .and_then(|package| package.get("metadata"))
        .and_then(|metadata| metadata.get("atomos"));
    facts.is_some_and(|facts| {
        facts.get("role").is_some()
            || facts.get("host").and_then(toml::Value::as_str) == Some("command-line")
    })
}

/// Whether `manifest`'s `[dependencies]` hold [`VERSION`], under its own
/// name or renamed.
fn links_the_version(manifest: &toml::Table) -> bool {
    manifest
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .is_some_and(|dependencies| {
            dependencies.iter().any(|(name, entry)| {
                entry
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(name)
                    == VERSION
            })
        })
}

/// §5d rule 2: the sections in their order, `publish` inherited, the
/// description the sentence of §5's table, each table of dependencies in
/// the order of their names, and a program an image carries or a command
/// line installed linking [`VERSION`].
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
        if answers_its_version(&read) && !links_the_version(&read) {
            found.push(finding(
                manifest,
                0,
                SHAPE,
                format!(
                    "{name} builds a program an image carries or a command line installed, and does not depend on {VERSION}, its answer to --version (decision 0068)"
                ),
            ));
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
    statement: "a member manifest has its sections in one order, inherits publish, says its row's sentence, lists its dependencies by name, and a program an image carries or a command line installed depends on atomos-version",
    verifies: &[],
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[CONTRIBUTING, "crates/"],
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
                line: 0,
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
                says: "and does not depend on atomos-version",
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
                says: "and does not depend on atomos-version",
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
// §4: every direct dependency with its decision.
// ---------------------------------------------------------------------

/// The id of the rule of §4's records (decision 0279).
const RECORDED: &str = "C-DEPS-1";

/// The decisions' directory.
const DECISIONS: &str = "docs/decisions/";

/// The table of dependencies a crate's own code is built with: its
/// `[dependencies]`, and each target's.
pub(crate) const BUILT_WITH: [&str; 1] = ["dependencies"];

/// The packages a manifest depends on directly, outside atomos's own, in
/// every table of dependencies, in order.
fn dependencies(manifest: &toml::Table, inherited: Option<&toml::Table>) -> BTreeSet<String> {
    packages(manifest, inherited, &DEPENDENCY_TABLES)
        .into_iter()
        .filter(|name| !name.starts_with("atomos-"))
        .collect()
}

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
fn names(text: &str, word: &str) -> bool {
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

/// §4: every direct dependency of a member or of the fuzz targets has a
/// paragraph in docs/decisions/ that names it.
fn recorded(tree: &Tree) -> Vec<Finding> {
    let decisions: Vec<String> = tree
        .under(&[DECISIONS])
        .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
        .collect();
    let mut found = Vec::new();
    if decisions.is_empty() {
        found.push(finding(
            DECISIONS,
            0,
            RECORDED,
            "docs/decisions/ is not there, and the dependencies' record reads it: a check with nothing to read holds nothing (§10)".to_owned(),
        ));
        return found;
    }
    // The root's entries, which an inherited dependency is read through;
    // a root that is no TOML is §5's finding.
    let root = toml_of(tree, ROOT, RECORDED).ok();
    let inherited = root
        .as_ref()
        .and_then(|root| root.get("workspace"))
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(toml::Value::as_table);
    let mut manifests = crate_manifests(tree);
    if tree.file(FUZZ).is_some() {
        manifests.push(FUZZ);
    }
    for manifest in manifests {
        // A manifest that is no TOML is §5's one finding, which reads
        // every member's.
        let Ok(read) = toml_of(tree, manifest, RECORDED) else {
            continue;
        };
        let crate_name = package_name(&read).unwrap_or(manifest);
        for dependency in dependencies(&read, inherited) {
            if !decisions.iter().any(|text| names(text, &dependency)) {
                found.push(finding(
                    manifest,
                    0,
                    RECORDED,
                    format!(
                        "{crate_name} depends on \"{dependency}\" with no entry in docs/decisions/: write what it does, why this one, and what the alternative was"
                    ),
                ));
            }
        }
    }
    found
}

/// A decision that names `syn`.
const DECIDED: (&str, &str) = ("docs/decisions/0001-syn.md", "# syn, the parser\n");

/// §4's rule.
pub(crate) const DEPENDENCY_RECORDS: Rule = Rule {
    id: RECORDED,
    statement: "every direct dependency of a member or of the fuzz targets has a paragraph in docs/decisions/",
    verifies: &[],
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, DECISIONS, "crates/", FUZZ],
    check: recorded,
    breakers: Cases::of(&[
        Breaker {
            name: "a dependency no decision names",
            files: &[
                DECIDED,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nquote = { workspace = true }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a depends on \"quote\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "a target's dependency no decision names",
            files: &[
                DECIDED,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[target.'cfg(unix)'.dependencies]\nquote = { workspace = true }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a depends on \"quote\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "a dependency the workspace renames, whose package no decision names",
            files: &[
                DECIDED,
                (
                    ROOT,
                    "[workspace.dependencies]\nsyn = { package = \"quote\", version = \"1\" }\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dependencies]\nsyn = { workspace = true }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a depends on \"quote\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "a dependency renamed in the fuzz targets' manifest, whose package no decision names",
            files: &[
                DECIDED,
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\nsyn = { package = \"quote\", version = \"1\" }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: FUZZ,
                line: 0,
                says: "atomos-fuzz depends on \"quote\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "a name only as part of another word",
            files: &[
                (
                    "docs/decisions/0002-synapse.md",
                    "# synapse and syn_tools\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[dev-dependencies]\nsyn = { workspace = true }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a depends on \"syn\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "a fuzz target's dependency no decision names",
            files: &[
                DECIDED,
                (
                    FUZZ,
                    "[package]\nname = \"atomos-fuzz\"\n\n[dependencies]\nlibfuzzer-sys = \"0.4\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: FUZZ,
                line: 0,
                says: "atomos-fuzz depends on \"libfuzzer-sys\" with no entry in docs/decisions/",
            }]),
        },
        Breaker {
            name: "no decisions to read",
            files: &[(
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: DECISIONS,
                line: 0,
                says: "docs/decisions/ is not there",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "every dependency decided, atomos's own passed over",
        files: &[
            DECIDED,
            (
                "crates/atomos-a/Cargo.toml",
                "[package]\nname = \"atomos-a\"\n\n[dependencies]\natomos-b = { workspace = true }\nsyn = { workspace = true }\n",
            ),
            (
                FUZZ,
                "[package]\nname = \"atomos-fuzz\"\n\n[build-dependencies]\nsyn = \"3\"\n",
            ),
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        DEPENDENCY_RECORDS, MANIFEST_SHAPE, WORKSPACE_VERSIONS, compatibility, headers, matches,
        names, row, versions,
    };
    use crate::Tree;

    #[test]
    fn a_manifest_that_is_no_toml_is_one_finding_of_section_five() {
        // One finding per cause: §5 reads every member's manifest and says
        // one that is no TOML; §5d.1, §5d.2 and §4 pass over it. Oracle:
        // each rule's first passing tree, a broken member added.
        for rule in [WORKSPACE_VERSIONS, MANIFEST_SHAPE, DEPENDENCY_RECORDS] {
            let mut tree: Tree = rule.passers.all()[0].tree();
            tree.insert("crates/atomos-broken/Cargo.toml", "[package\n");
            let found = (rule.check)(&tree);
            assert_eq!(found, Vec::new(), "{}", rule.id);
        }
    }

    #[test]
    fn a_lock_s_package_of_no_name_or_version_is_passed_over() {
        let lock: toml::Table = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"b\"\n\n[[package]]\nversion = \"2.0.0\"\n"
            .parse()
            .expect("a lock");
        let read = versions(&lock);
        assert_eq!(read.len(), 1);
        assert_eq!(read["a"].iter().copied().collect::<Vec<_>>(), ["1.0.0"]);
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
            "a lock that is no TOML",
            "Cargo.lock is no TOML",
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
            "atomos-a builds a program an image carries or a command line installed, and does not depend on atomos-version",
        ),
        (
            "C-MANIFEST-1",
            "a command line installed without atomos-version",
            "atomos-a builds a program an image carries or a command line installed, and does not depend on atomos-version",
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
            "C-DEPS-1",
            "a dependency no decision names",
            "atomos-a depends on \"quote\" with no entry in docs/decisions/",
        ),
        (
            "C-DEPS-1",
            "a target's dependency no decision names",
            "atomos-a depends on \"quote\"",
        ),
        (
            "C-DEPS-1",
            "a dependency the workspace renames, whose package no decision names",
            "atomos-a depends on \"quote\"",
        ),
        (
            "C-DEPS-1",
            "a dependency renamed in the fuzz targets' manifest, whose package no decision names",
            "atomos-fuzz depends on \"quote\"",
        ),
        (
            "C-DEPS-1",
            "a name only as part of another word",
            "atomos-a depends on \"syn\"",
        ),
        (
            "C-DEPS-1",
            "a fuzz target's dependency no decision names",
            "atomos-fuzz depends on \"libfuzzer-sys\"",
        ),
        (
            "C-DEPS-1",
            "no decisions to read",
            "docs/decisions/ is not there",
        ),
        (
            "C-LICENCE-1",
            "an exception unfenced",
            "deny.toml: mdbook-core is excepted from the licence policy and not fenced in",
        ),
        (
            "C-LICENCE-1",
            "an exception fenced with no wrapper",
            "deny.toml: mdbook-core is excepted from the licence policy and not fenced in",
        ),
        (
            "C-LICENCE-1",
            "a shipped crate as a wrapper",
            "deny.toml: mdbook-core may be reached through atomos-cli, which is neither atomos-manual-build nor excepted itself",
        ),
        (
            "C-LICENCE-1",
            "no configuration to read",
            "deny.toml is not there",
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
    ];

    #[test]
    fn every_breaker_is_found_for_its_own_reason() {
        // Oracle: the failure each breaker was written to cause, as the
        // script's breakers named it; every breaker of the deps rules has
        // its row, and its row's words are among what it is found for.
        let mut named = 0;
        for rule in &crate::of(crate::Set::Deps) {
            for breaker in rule.breakers.all() {
                let expected = EXPECTED
                    .iter()
                    .find(|(id, name, _)| *id == rule.id && *name == breaker.name)
                    .unwrap_or_else(|| {
                        panic!("{}: '{}' has no expected finding", rule.id, breaker.name)
                    });
                let found = (rule.check)(&breaker.tree());
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.message.contains(expected.2)),
                    "{}: '{}' is not found for '{}': {found:?}",
                    rule.id,
                    breaker.name,
                    expected.2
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
