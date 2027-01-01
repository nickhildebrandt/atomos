// SPDX-License-Identifier: Apache-2.0

//! §5: the direction between the workspace's crates.
//!
//! `ci/dependency-direction.tsv` is §5's table in one place: each crate of
//! the workspace, and the crates a build of it may link, so that adding an
//! edge is a deliberate, reviewable diff. The rule reads the table and the
//! manifests from the index ([`crate::workspace`]) and holds the two to
//! each other: every member is a row and every row a member, and every
//! crate of the workspace a member's `[dependencies]` or
//! `[build-dependencies]` names -- a target's among them, by the package it
//! is, whatever the entry or the workspace renamed it to, which the shell's
//! parser let through (defect D6) -- is on its row. A development dependency is
//! in no build and not held to it (§5d rule 3). `atomos-revision` is only
//! ever a build dependency, for the build script that reads it. A crate
//! that binds a C library one program alone links -- `atomos-pam`, the
//! login daemon's -- is linked by that program's crate alone, whatever a
//! row permits (decision 0039): its `#[link]` would ask every other build
//! for the library.
//!
//! A row may name, after its links, the crates a build of it reaches
//! through no chain of links at all (`unreached:`): the configuration, the
//! build and the engine link no program's loader (decision 0086, the
//! dependency audit's item 9), which a permitted edge of a crate between --
//! a program's crate the build writes a file for -- would bring back with
//! no edge of their own. The rule follows every chain of the members'
//! builds and names the first it finds to each such crate.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atomos_tsv::list;

use crate::manifests::ROOT;
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, workspace,
};

/// The rule's id (decision 0279).
const ID: &str = "C-CRATES-2";

/// The table.
const TABLE: &str = "ci/dependency-direction.tsv";

/// The key of a row's column of the crates it may link, which a leaf's
/// row has none of.
const LINKS: &str = "links:";

/// The key of a row's column of the crates a build of it reaches through
/// no chain of links, which most rows have none of.
const UNREACHED: &str = "unreached:";

/// The crate a build script alone links.
const BUILD_ONLY: &str = "atomos-revision";

/// The harness, which a development dependency alone names.
const HARNESS: &str = "atomos-testkit";

/// Each crate that binds a C library one program alone links, and that
/// program's crate: whatever a row permits, no other crate's build may
/// link it, for its `#[link]` would hand the library to that build's link
/// too. Linux-PAM is the login daemon's (decision 0039, amended
/// 2026-12-24).
const SOLE: &[(&str, &str)] = &[("atomos-pam", "atomos-login")];

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The table's columns, as its header declares them: the crate, the crates
/// it may link -- a column a leaf's row has none of -- the crates a build
/// of it reaches through no chain of links -- a column most rows have none
/// of -- each read by the lists' reader, and why.
const COLUMNS: [&str; 4] = ["crate", "[links:]", "[unreached:]", "why"];

/// The table's rows: each crate, with the line it is on, the crates it may
/// link and the crates it reaches through no chain of links.
type Rows = BTreeMap<String, (usize, Vec<String>, Vec<String>)>;

/// The words of the row's keyed column that begins with `key`: none where
/// the row has no such column.
fn column(keyed: &[String], key: &str) -> Vec<String> {
    keyed
        .iter()
        .find_map(|column| column.strip_prefix(key))
        .map_or_else(Vec::new, |words| {
            words.split_whitespace().map(str::to_owned).collect()
        })
}

/// The table's rows, and a finding for each line that is no row; or the
/// finding that its header does not declare the columns the rule reads.
fn table(text: &str) -> Result<(Rows, Vec<Finding>), Finding> {
    let declaration = list::declaration(text, &COLUMNS)
        .map_err(|undeclared| finding(TABLE, 0, atomos_error::said(&undeclared)))?;
    let (read, misread) = list::rows(text, &declaration);
    let mut findings: Vec<Finding> = misread
        .into_iter()
        .map(|(line, _)| {
            let row = text.lines().nth(line - 1).unwrap_or_default();
            finding(
                TABLE,
                line,
                format!(
                    "\"{row}\" is no row: write the crate, a tab, `{LINKS}` and the crates it may \
                     link, a tab, and why"
                ),
            )
        })
        .collect();
    let mut rows = BTreeMap::new();
    for row in read {
        let linked = column(&row.keyed, LINKS);
        let unreached = column(&row.keyed, UNREACHED);
        if rows
            .insert(row.first.clone(), (row.line, linked, unreached))
            .is_some()
        {
            findings.push(finding(
                TABLE,
                row.line,
                format!("names {} a second time: a crate has one row", row.first),
            ));
        }
    }
    Ok((rows, findings))
}

/// Every crate whose row or links break §5's direction.
fn check(tree: &Tree) -> Vec<Finding> {
    let Some(text) = tree.file(TABLE) else {
        return vec![finding(
            TABLE,
            0,
            "is not in the index, so nothing says which way the crates may depend".to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    let (rows, mut findings) = match table(&text) {
        Ok(table) => table,
        Err(undeclared) => return vec![undeclared],
    };
    let workspace = workspace::read(tree);
    // A manifest unread -- the `deps` stage's §5 says it -- leaves its
    // crate's name unknown: whether a row is a member's is then not known
    // either.
    let known = workspace.complete;
    for member in &workspace.members {
        let Some((_, allowed, _)) = rows.get(member.name.as_str()) else {
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "declares crate \"{}\", not one of the crates in §5: either rename it or \
                     amend §5 and {TABLE} together",
                    member.name
                ),
            ));
            continue;
        };
        for (kind, linked) in workspace.edges(member) {
            let linked = linked.name.as_str();
            if let Some((_, owner)) = SOLE
                .iter()
                .find(|(bound, owner)| *bound == linked && *owner != member.name)
            {
                findings.push(finding(
                    &member.path(),
                    0,
                    format!(
                        "{} depends on {linked} (a {kind} dependency), whose library {owner} \
                         alone links, whatever a row permits (decision 0039): every build that \
                         links {linked} asks for the library too; ask {owner} for what the crate \
                         needs",
                        member.name
                    ),
                ));
                continue;
            }
            if linked == BUILD_ONLY && kind != "build" {
                findings.push(finding(
                    &member.path(),
                    0,
                    format!(
                        "{} depends on {linked} under [dependencies], and {linked} is only ever \
                         a build dependency: list it under [build-dependencies], for the build \
                         script that reads it",
                        member.name
                    ),
                ));
            }
            if allowed.iter().any(|allowed| allowed == linked) {
                continue;
            }
            let remedy = if linked == HARNESS {
                "list it under [dev-dependencies]: the harness is in no build (§5d rule 3), and \
                 what the product needs from it moves into the product"
            } else {
                "invert the dependency, or move the shared type down into a crate both may see"
            };
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{} depends on {linked}, which §5 does not permit (a {kind} dependency): \
                     {remedy}",
                    member.name
                ),
            ));
        }
    }
    findings.extend(reached(&workspace, &rows));
    for (name, (line, _, _)) in &rows {
        if known && workspace.member(name).is_none() {
            findings.push(finding(
                TABLE,
                *line,
                format!(
                    "names {name}, which is no member of the workspace: the table and the \
                     members in {ROOT} are two halves of one statement; change both"
                ),
            ));
        }
    }
    findings
}

/// A finding for each crate a row says its builds never reach that a
/// chain of the members' build edges reaches from it, naming the chain;
/// and for each such crate that is no member, which no chain could reach
/// and so nothing would hold.
fn reached(workspace: &workspace::Workspace, rows: &Rows) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (name, (line, _, unreached)) in rows {
        if unreached.is_empty() {
            continue;
        }
        for never in unreached {
            if workspace.complete && workspace.member(never).is_none() {
                findings.push(finding(
                    TABLE,
                    *line,
                    format!(
                        "says {name} never reaches {never}, which is no member of the \
                         workspace: name a member, or no row holds anything"
                    ),
                ));
            }
        }
        let Some(start) = workspace.member(name) else {
            continue;
        };
        // Breadth first, so that the chain said is a shortest one: each
        // crate reached, with the crate it was first reached from.
        let mut from: BTreeMap<&str, &str> = BTreeMap::new();
        let mut seen: BTreeSet<&str> = BTreeSet::from([start.name.as_str()]);
        let mut queue = VecDeque::from([start]);
        while let Some(member) = queue.pop_front() {
            for (_, linked) in workspace.edges(member) {
                if !seen.insert(linked.name.as_str()) {
                    continue;
                }
                from.insert(linked.name.as_str(), member.name.as_str());
                queue.push_back(linked);
            }
        }
        for never in unreached {
            if !seen.contains(never.as_str()) {
                continue;
            }
            let mut chain = vec![never.as_str()];
            let mut at = never.as_str();
            while let Some(&before) = from.get(at) {
                chain.push(before);
                at = before;
            }
            chain.reverse();
            findings.push(finding(
                &start.path(),
                0,
                format!(
                    "{name} reaches {never} through {}, which its row says no build of it \
                     reaches: link what the crate between holds of it from a crate of its own \
                     that does not link {never}, as a program's definition stands beside the \
                     program",
                    chain.join(" -> ")
                ),
            ));
        }
    }
    findings
}

/// The root manifest, the members' and the table.
const PLACES: &[&str] = &[ROOT, "crates/", TABLE];

/// A workspace of two leaves, `atomos-gettext` and `atomos-textdomain`,
/// whose root renames the second, for the cases.
const ROOT_OF_TWO: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-gettext\", \"crates/atomos-textdomain\"]\n\n\
     [workspace.dependencies]\n\
     domains = { package = \"atomos-textdomain\", path = \"crates/atomos-textdomain\" }\n\
     atomos-textdomain = { path = \"crates/atomos-textdomain\" }\n",
);

/// The second leaf.
const TEXTDOMAIN: (&str, &str) = (
    "crates/atomos-textdomain/Cargo.toml",
    "[package]\nname = \"atomos-textdomain\"\n",
);

/// The table of the two leaves.
const LEAVES: (&str, &str) = (
    TABLE,
    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n# Two leaves.\n\
     atomos-gettext\tlinks nothing\natomos-textdomain\tlinks nothing\n",
);

/// A workspace of the keyring and the binding of Linux-PAM.
const KEYRING_ROOT: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-keyring\", \"crates/atomos-pam\"]\n\n\
     [workspace.dependencies]\natomos-pam = { path = \"crates/atomos-pam\" }\n",
);

/// A workspace of the login daemon and the binding of Linux-PAM.
const LOGIN_ROOT: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-login\", \"crates/atomos-pam\"]\n\n\
     [workspace.dependencies]\natomos-pam = { path = \"crates/atomos-pam\" }\n",
);

/// The binding of Linux-PAM.
const PAM: (&str, &str) = (
    "crates/atomos-pam/Cargo.toml",
    "[package]\nname = \"atomos-pam\"\n",
);

/// A workspace of the configuration, a program's crate and the program's
/// loader, each linked by its version alone.
const LOADER_ROOT: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-config\", \"crates/atomos-lease-names\", \
     \"crates/atomos-lease-names-definition\", \"crates/atomos-ingress\"]\n",
);

/// The program's crate, which links the loader.
const PROGRAM: (&str, &str) = (
    "crates/atomos-lease-names/Cargo.toml",
    "[package]\nname = \"atomos-lease-names\"\n\n[dependencies]\natomos-ingress = \"0\"\n",
);

/// The program's definition, a leaf.
const DEFINITION: (&str, &str) = (
    "crates/atomos-lease-names-definition/Cargo.toml",
    "[package]\nname = \"atomos-lease-names-definition\"\n",
);

/// The loader, a leaf.
const LOADER: (&str, &str) = (
    "crates/atomos-ingress/Cargo.toml",
    "[package]\nname = \"atomos-ingress\"\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every crate links only the crates its row of ci/dependency-direction.tsv names, \
            every member is a row, and no chain of links reaches a crate a row says its \
            crate never reaches",
    verifies: &["REQ-CI-38", "C-CRATES-7"],
    // Positive (decision 0279): the table matched to the manifests, both
    // ways.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an edge the table does not permit, renamed by the workspace",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n\n[dependencies]\ndomains = { workspace = true }\n",
                ),
                LEAVES,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gettext/Cargo.toml",
                line: 0,
                says: "depends on atomos-textdomain, which \u{a7}5 does not permit (a normal dependency)",
            }]),
        },
        Breaker {
            name: "an edge of a build script the table does not permit",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n\n[build-dependencies]\natomos-textdomain.workspace = true\n",
                ),
                LEAVES,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gettext/Cargo.toml",
                line: 0,
                says: "does not permit (a build dependency)",
            }]),
        },
        Breaker {
            name: "an edge declared for a target alone, which the shell's parser let through (D6)",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n\n[target.'cfg(unix)'.dependencies]\natomos-textdomain = { workspace = true }\n",
                ),
                LEAVES,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gettext/Cargo.toml",
                line: 0,
                says: "does not permit (a normal dependency)",
            }]),
        },
        Breaker {
            name: "an edge renamed in the crate's own manifest, which the shell's parser let \
                   through (D6)",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n\n[dependencies]\ntext = { package = \"atomos-textdomain\", path = \"../atomos-textdomain\" }\n",
                ),
                LEAVES,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-gettext/Cargo.toml",
                line: 0,
                says: "depends on atomos-textdomain, which \u{a7}5 does not permit (a normal dependency)",
            }]),
        },
        Breaker {
            name: "the harness and the revision linked by a build",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-testkit\", \"crates/atomos-revision\"]\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n[dependencies]\natomos-testkit = \"0\"\natomos-revision = \"0\"\n",
                ),
                (
                    "crates/atomos-testkit/Cargo.toml",
                    "[package]\nname = \"atomos-testkit\"\n",
                ),
                (
                    "crates/atomos-revision/Cargo.toml",
                    "[package]\nname = \"atomos-revision\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-a\tlinks: atomos-revision\twhy\natomos-testkit\twhy\natomos-revision\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/Cargo.toml",
                    line: 0,
                    says: "atomos-revision is only ever a build dependency",
                },
                Expected {
                    path: "crates/atomos-a/Cargo.toml",
                    line: 0,
                    says: "depends on atomos-testkit, which \u{a7}5 does not permit (a normal dependency): list it under [dev-dependencies]",
                },
            ]),
        },
        Breaker {
            name: "a member that is no row, a row that is no member, a row twice and a line that is no row",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-textdomain\twhy\natomos-textdomain\twhy\natomos-gone\twhy\nno row\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "ci/dependency-direction.tsv",
                    line: 6,
                    says: "\"no row\" is no row: write the crate, a tab, `links:` and the crates it may link, a tab, and why",
                },
                Expected {
                    path: "ci/dependency-direction.tsv",
                    line: 4,
                    says: "names atomos-textdomain a second time: a crate has one row",
                },
                Expected {
                    path: "crates/atomos-gettext/Cargo.toml",
                    line: 0,
                    says: "declares crate \"atomos-gettext\", not one of the crates in",
                },
                Expected {
                    path: "ci/dependency-direction.tsv",
                    line: 5,
                    says: "names atomos-gone, which is no member of the workspace: the table and the members in Cargo.toml are two halves of one statement; change both",
                },
            ]),
        },
        Breaker {
            name: "the table moved away",
            files: &[ROOT_OF_TWO, TEXTDOMAIN],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/dependency-direction.tsv",
                line: 0,
                says: "is not in the index, so nothing says which way the crates may depend",
            }]),
        },
        Breaker {
            name: "a crate that links the login daemon's binding of Linux-PAM, which its row \
                   permits",
            files: &[
                KEYRING_ROOT,
                PAM,
                (
                    "crates/atomos-keyring/Cargo.toml",
                    "[package]\nname = \"atomos-keyring\"\n\n[dependencies]\natomos-pam = { workspace = true }\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-keyring\tlinks: atomos-pam\twhy\natomos-pam\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-keyring/Cargo.toml",
                line: 0,
                says: "atomos-keyring depends on atomos-pam (a normal dependency), whose library atomos-login",
            }]),
        },
        Breaker {
            name: "a table whose header declares other columns",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[uses:]\twhy\n\
                     atomos-gettext\twhy\natomos-textdomain\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/dependency-direction.tsv",
                line: 0,
                says: "declares the columns `crate [uses:] why`, where its reader reads `crate [links:] [unreached:] why`",
            }]),
        },
        Breaker {
            name: "the configuration reaching a program's loader through the program's crate, \
                   which its row says it never reaches",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[dependencies]\natomos-lease-names = \"0\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tlinks: atomos-lease-names\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-config/Cargo.toml",
                line: 0,
                says: "atomos-config reaches atomos-ingress through atomos-config -> atomos-lease-names -> atomos-ingress, which its row says no build of it reaches",
            }]),
        },
        Breaker {
            name: "a row that says its crate never reaches a crate that is no member",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tunreached: atomos-ingres\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/dependency-direction.tsv",
                line: 3,
                says: "says atomos-config never reaches atomos-ingres, which is no member of the workspace",
            }]),
        },
        Breaker {
            name: "a row of a crate that is no member, saying what its builds never reach",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\twhy\natomos-gone\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "ci/dependency-direction.tsv",
                line: 4,
                says: "names atomos-gone, which is no member of the workspace",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "the configuration linking a program's definition alone, and the program, \
                   which links the loader, for its tests alone",
            files: &[
                LOADER_ROOT,
                PROGRAM,
                DEFINITION,
                LOADER,
                (
                    "crates/atomos-config/Cargo.toml",
                    "[package]\nname = \"atomos-config\"\n\n[dependencies]\n\
                     atomos-lease-names-definition = \"0\"\n\n[dev-dependencies]\n\
                     atomos-lease-names = \"0\"\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-config\tlinks: atomos-lease-names-definition\tunreached: atomos-ingress\twhy\n\
                     atomos-lease-names\tlinks: atomos-ingress\twhy\n\
                     atomos-lease-names-definition\twhy\natomos-ingress\twhy\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "the login daemon, the one crate that links its binding of Linux-PAM",
            files: &[
                LOGIN_ROOT,
                PAM,
                (
                    "crates/atomos-login/Cargo.toml",
                    "[package]\nname = \"atomos-login\"\n\n[dependencies]\natomos-pam = { workspace = true }\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n\
                     atomos-login\tlinks: atomos-pam\twhy\natomos-pam\twhy\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a workspace of two whose one edge, renamed, its build script's and a development \
               dependency's, the table permits",
            files: &[
                ROOT_OF_TWO,
                TEXTDOMAIN,
                (
                    "crates/atomos-gettext/Cargo.toml",
                    "[package]\nname = \"atomos-gettext\"\n\n[dependencies]\ndomains = { workspace = true }\n\
                 regex = \"1\"\n\n[build-dependencies]\natomos-textdomain = { workspace = true }\n\n\
                 [dev-dependencies]\natomos-gone = { workspace = true }\n",
                ),
                (
                    TABLE,
                    "# kind: data\n# columns:\tcrate\t[links:]\t[unreached:]\twhy\n# Two crates.\n\n\
                     atomos-gettext\tlinks: atomos-textdomain\twhy\natomos-textdomain\twhy\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use super::RULE;

    /// Verifies: REQ-CI-38. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5's table and its remedies).
    /// Each way a crate departs from the table is said with its remedy: the
    /// edge by the package it is and its kind, the harness to the
    /// development dependencies, the revision to the build dependencies,
    /// each side of the table without the other, and the binding of
    /// Linux-PAM linked by a crate but the login daemon, whatever its row
    /// permits; and a table whose header declares other columns than the
    /// rule reads, said at the table.
    #[test]
    fn each_departure_from_the_table_is_said_with_its_remedy() {
        let said = |case: usize| -> Vec<String> {
            let mut said: Vec<String> = (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect();
            said.sort();
            said
        };
        assert_eq!(
            said(0),
            [
                "crates/atomos-gettext/Cargo.toml:0:0: atomos-gettext depends on atomos-textdomain, \
                 which §5 does not permit (a normal dependency): invert the dependency, or move \
                 the shared type down into a crate both may see (C-CRATES-2)"
            ]
        );
        assert!(said(1)[0].contains("which §5 does not permit (a build dependency)"));
        assert_eq!(
            said(2),
            [
                "crates/atomos-gettext/Cargo.toml:0:0: atomos-gettext depends on atomos-textdomain, \
                 which §5 does not permit (a normal dependency): invert the dependency, or move \
                 the shared type down into a crate both may see (C-CRATES-2)"
            ]
        );
        assert_eq!(said(3), said(2));
        let harness = said(4);
        assert_eq!(harness.len(), 2, "{harness:?}");
        assert!(harness[0].contains(
            "depends on atomos-revision under [dependencies], and atomos-revision is only ever a \
             build dependency"
        ));
        assert!(harness[1].contains(
            "atomos-a depends on atomos-testkit, which §5 does not permit (a normal dependency): \
             list it under [dev-dependencies]"
        ));
        assert_eq!(
            said(5),
            [
                "ci/dependency-direction.tsv:4:0: names atomos-textdomain a second time: a crate \
                 has one row (C-CRATES-2)",
                "ci/dependency-direction.tsv:5:0: names atomos-gone, which is no member of the \
                 workspace: the table and the members in Cargo.toml are two halves of one \
                 statement; change both (C-CRATES-2)",
                "ci/dependency-direction.tsv:6:0: \"no row\" is no row: write the crate, a tab, \
                 `links:` and the crates it may link, a tab, and why (C-CRATES-2)",
                "crates/atomos-gettext/Cargo.toml:0:0: declares crate \"atomos-gettext\", not one \
                 of the crates in §5: either rename it or amend §5 and \
                 ci/dependency-direction.tsv together (C-CRATES-2)",
            ]
        );
        assert_eq!(
            said(6),
            [
                "ci/dependency-direction.tsv:0:0: is not in the index, so nothing says which way \
              the crates may depend (C-CRATES-2)"
            ]
        );
        assert_eq!(
            said(7),
            [
                "crates/atomos-keyring/Cargo.toml:0:0: atomos-keyring depends on atomos-pam (a \
                 normal dependency), whose library atomos-login alone links, whatever a row \
                 permits (decision 0039): every build that links atomos-pam asks for the library \
                 too; ask atomos-login for what the crate needs (C-CRATES-2)"
            ]
        );
        assert_eq!(
            said(8),
            [
                "ci/dependency-direction.tsv:0:0: declares the columns `crate [uses:] why`, where \
                 its reader reads `crate [links:] [unreached:] why` (C-CRATES-2)"
            ]
        );
        assert_eq!(RULE.breakers.all().len(), 12);
    }

    /// Verifies: REQ-CI-38 and decision 0086 (the configuration, the build
    /// and the engine link no program's loader). Technique: partition -- a
    /// chain through a crate between, a crate never reached that is no
    /// member, a row of no member that says what it never reaches. Oracle:
    /// specification (CONTRIBUTING §5's `unreached:`).
    /// A crate a row says its builds never reach is reached through no chain
    /// of build edges, the chain said where one is; the development
    /// dependencies are in no chain (the passer).
    #[test]
    fn a_crate_reached_through_a_crate_between_is_said_with_its_chain() {
        let said = |case: usize| -> Vec<String> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            said(9),
            [
                "crates/atomos-config/Cargo.toml:0:0: atomos-config reaches atomos-ingress \
                 through atomos-config -> atomos-lease-names -> atomos-ingress, which its row \
                 says no build of it reaches: link what the crate between holds of it from a \
                 crate of its own that does not link atomos-ingress, as a program's definition \
                 stands beside the program (C-CRATES-2)"
            ]
        );
        assert_eq!(
            said(10),
            [
                "ci/dependency-direction.tsv:3:0: says atomos-config never reaches \
                 atomos-ingres, which is no member of the workspace: name a member, or no row \
                 holds anything (C-CRATES-2)"
            ]
        );
        // A row of no member is said as such, once, and no chain is looked
        // for from a crate that is not there.
        let gone = said(11);
        assert_eq!(gone.len(), 1, "{gone:?}");
        assert!(
            gone[0].starts_with(
                "ci/dependency-direction.tsv:4:0: names atomos-gone, which is no member of the \
                 workspace"
            ),
            "{gone:?}"
        );
    }

    /// Verifies: REQ-CI-38. Technique: fault-injection. Oracle: specification
    /// (one cause, one finding: the `deps` stage's §5 says a manifest it
    /// cannot read).
    /// A member's manifest that cannot be read leaves its crate unknown, so
    /// no row is called a row of no member for it.
    #[test]
    fn a_manifest_unread_calls_no_row_one_of_no_member() {
        let mut tree = RULE.breakers.all()[0].tree();
        tree.insert("crates/atomos-gettext/Cargo.toml", "[package\n");
        assert_eq!((RULE.check)(&tree), []);
    }
}
