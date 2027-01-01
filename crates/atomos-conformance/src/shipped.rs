// SPDX-License-Identifier: Apache-2.0

//! §5: what a release ships links neither the cache epochs' crate nor a
//! reading of TOML.
//!
//! Two crates of the workspace are the development tools' and the build
//! scripts', never a shipped program's ([`UNSHIPPED`]): `atomos-epoch`,
//! what the build scripts share to work out a cache epoch, linked into a
//! build script and never into the program it builds (decision 0252), and
//! `atomos-cargo-workspace`, the workspace's reader of a manifest and of
//! the lock on the `toml` crate's document (decision 0200's amendment of
//! 2026-12-28). And `toml` itself is a crate of the development tools
//! (`ci/dependencies.tsv`): a shipped program reads Cargo's configuration by
//! `atomos-cargo`'s strict line reader, and carries no reading of TOML for
//! code it never runs ([`FOREIGN`]).
//!
//! Until roadmap M22.402 -- the conformance and differential tests of
//! atomos's image codecs -- is done, no shipped program links
//! `atomos-pdf-image`, PDF's image filters on those codecs, which read
//! hostile files, nor `atomos-pdf-interpret`, which links them: they are
//! built and tested, and wait in [`UNSHIPPED`] until then (decision 0254).
//!
//! What a program links is a closure no one manifest says: a crate it
//! links that took one of them on would bring it in without a line of the
//! program changing. So the rule follows, from every program the release
//! set ships -- `crates/atomos-epoch/data/release-set.tsv`, each row but a
//! tool the release is made with -- the normal dependencies of the
//! workspace's members, a target's among them, by the package each is
//! ([`workspace::Workspace::edges`]), breadth first: what a build script
//! links is linked into the build script, and what a test links into the
//! test, neither into the program. Each edge onto a crate of either list is
//! said once, at the manifest of the crate that makes it, with a shortest
//! way from a program to it. What the set is, is the `deps` stage's job
//! `derived` to hold; a package the set names that is no member is left to
//! it.

use std::collections::{BTreeMap, VecDeque};

use crate::manifests::ROOT;
use crate::{
    Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree, workspace,
};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-CRATES-4";

/// The release set: every program the release builds, with its kind.
const RELEASE_SET: &str = "crates/atomos-epoch/data/release-set.tsv";

/// The kind of the set's rows that the release is made with, and ships
/// not.
const TOOL: &str = "release-tool";

/// The crates of the workspace no shipped program links, each with why.
const UNSHIPPED: [(&str, &str); 4] = [
    (
        "atomos-epoch",
        "what the build scripts share to work out a cache epoch, only ever a build dependency \
         (decision 0252)",
    ),
    (
        "atomos-cargo-workspace",
        "the workspace's reader of a manifest and of the lock, on the toml crate's document, a \
         crate of the development tools (decision 0200's amendment of 2026-12-28)",
    ),
    (
        "atomos-pdf-image",
        "PDF's image filters on atomos's codecs, which read hostile files, until roadmap M22.402 \
         (the codecs' conformance and differential tests) is done (the coordinator, 2026-12-25; \
         decision 0254)",
    ),
    (
        "atomos-pdf-interpret",
        "the PDF interpreter, which links atomos-pdf-image's codecs, until roadmap M22.402 is \
         done (decision 0254; the review of pdfinterpret, ruling 9)",
    ),
];

/// The packages outside the workspace no shipped program links, each with
/// why.
const FOREIGN: [(&str, &str); 1] = [(
    "toml",
    "a reading of TOML, which ci/dependencies.tsv keeps to the development tools: a shipped \
     program reads Cargo's configuration by atomos-cargo's line reader",
)];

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

/// The packages of the programs `text`, the release set, ships: each row's
/// package but a tool's, once each, in the set's order.
fn shipped(text: &str) -> Vec<&str> {
    let mut packages: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').collect();
        if let [_, package, kind, ..] = columns.as_slice()
            && *kind != TOOL
            && !packages.contains(package)
        {
            packages.push(package);
        }
    }
    packages
}

/// Every member a build of `roots` links by its normal dependencies, each
/// with a shortest way from one of them: breadth first, the roots in their
/// order -- each looked up once, a package that is no member passed over
/// -- and never into a crate of [`UNSHIPPED`], whose own edges are past the
/// one that is said. Each is the member itself, as the workspace hands it
/// on.
fn reached<'a>(workspace: &'a workspace::Workspace, roots: &[&'a str]) -> Ways<'a> {
    let mut ways: Ways<'a> = BTreeMap::new();
    let mut queue = VecDeque::new();
    // The roots are the set's packages, once each (`shipped`).
    for member in roots.iter().filter_map(|root| workspace.member(root)) {
        let name = member.name.as_str();
        ways.insert(name, (vec![name], member));
        queue.push_back(member);
    }
    while let Some(member) = queue.pop_front() {
        for (kind, linked) in workspace.edges(member) {
            let name = linked.name.as_str();
            if kind != "normal"
                || ways.contains_key(name)
                || UNSHIPPED.iter().any(|(unshipped, _)| *unshipped == name)
            {
                continue;
            }
            let mut way = ways
                .get(member.name.as_str())
                .map_or_else(Vec::new, |(way, _)| way.clone());
            way.push(name);
            ways.insert(name, (way, linked));
            queue.push_back(linked);
        }
    }
    ways
}

/// The crates reached, each with its way and the member it is.
type Ways<'a> = BTreeMap<&'a str, (Vec<&'a str>, &'a workspace::Member)>;

/// Every edge of a shipped program's closure onto a crate of [`UNSHIPPED`]
/// or a package of [`FOREIGN`].
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    if !workspace.has_root() {
        return Vec::new();
    }
    let Some(text) = tree.file(RELEASE_SET) else {
        return vec![finding(
            RELEASE_SET,
            0,
            "is not in the index, so nothing says which programs a release ships: `cargo xtask \
             build features` writes it"
                .to_owned(),
        )];
    };
    let text = String::from_utf8_lossy(text);
    let ways = reached(&workspace, &shipped(&text));
    let mut findings = Vec::new();
    for (name, (way, member)) in &ways {
        for (kind, linked) in workspace.edges(member) {
            let linked = linked.name.as_str();
            let Some((_, why)) = UNSHIPPED
                .iter()
                .find(|(crate_name, _)| *crate_name == linked)
            else {
                continue;
            };
            if kind != "normal" {
                continue;
            }
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{name} links {linked} under [dependencies], and a release ships it ({}): \
                     {linked} is {why}, which no shipped program links; take the edge out, or \
                     make it a build or a development dependency",
                    way.iter()
                        .copied()
                        .chain([linked])
                        .collect::<Vec<_>>()
                        .join(" -> ")
                ),
            ));
        }
        for (kind, package) in workspace.linked(member) {
            let Some((_, why)) = FOREIGN.iter().find(|(foreign, _)| *foreign == package) else {
                continue;
            };
            if kind != "normal" {
                continue;
            }
            findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{name} links {package} under [dependencies], and a release ships it ({}): \
                     {package} is {why}; read it in a crate of the development tools",
                    way.join(" -> ")
                ),
            ));
        }
    }
    findings
}

/// The root manifest, the members' and the release set.
const PLACES: &[&str] = &[ROOT, "crates/", RELEASE_SET];

/// A workspace of a program, a crate between, the cache epochs' crate, the
/// reader of the workspace and a tool the release is made with.
const ROOT_OF_FIVE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-cli\", \"crates/atomos-engine\", \
     \"crates/atomos-epoch\", \"crates/atomos-cargo-workspace\", \"crates/atomos-tool\"]\n\n\
     [workspace.dependencies]\n\
     atomos-engine = { path = \"crates/atomos-engine\" }\n\
     epochs = { package = \"atomos-epoch\", path = \"crates/atomos-epoch\" }\n\
     atomos-cargo-workspace = { path = \"crates/atomos-cargo-workspace\" }\n\
     toml = \"1\"\n",
);

/// The release set: the command line ships, the tool does not.
const SET: (&str, &str) = (
    RELEASE_SET,
    "# <program>\t<package>\t<kind>\t<profile>\t<schema or ->\t<directory below /, - for none>\n\
     atomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
     atomos-tool\tatomos-tool\trelease-tool\trelease\t-\t-\n",
);

/// The command line, linking the engine.
const CLI: (&str, &str) = (
    "crates/atomos-cli/Cargo.toml",
    "[package]\nname = \"atomos-cli\"\n\n[dependencies]\natomos-engine = { workspace = true }\n",
);

/// The cache epochs' crate, linking nothing.
const EPOCH: (&str, &str) = (
    "crates/atomos-epoch/Cargo.toml",
    "[package]\nname = \"atomos-epoch\"\n",
);

/// The reader of the workspace, linking TOML's reading.
const READER: (&str, &str) = (
    "crates/atomos-cargo-workspace/Cargo.toml",
    "[package]\nname = \"atomos-cargo-workspace\"\n\n[dependencies]\ntoml = { workspace = true }\n",
);

/// The tool the release is made with, which reads the workspace.
const TOOL_CRATE: (&str, &str) = (
    "crates/atomos-tool/Cargo.toml",
    "[package]\nname = \"atomos-tool\"\n\n[dependencies]\n\
     atomos-cargo-workspace = { workspace = true }\ntoml = { workspace = true }\n",
);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "no program a release ships links atomos-epoch, atomos-cargo-workspace or toml, nor \
            atomos-pdf-image or atomos-pdf-interpret before roadmap M22.402, through whatever \
            crate between",
    verifies: &[],
    // Positive (decision 0279): the closure of what ships, held to the
    // crates it may not reach.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "the cache epochs' crate linked by a crate a shipped program links, renamed by \
                   the workspace",
            files: &[
                ROOT_OF_FIVE,
                SET,
                CLI,
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n\n[dependencies]\nepochs = { workspace = true }\n",
                ),
                EPOCH,
                READER,
                TOOL_CRATE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/Cargo.toml",
                line: 0,
                says: "atomos-engine links atomos-epoch under [dependencies], and a release ships it (atomos-cli -> atomos-engine -> atomos-epoch): atomos-epoch is what the build",
            }]),
        },
        Breaker {
            name: "the reader of the workspace linked by a target's dependencies",
            files: &[
                ROOT_OF_FIVE,
                SET,
                CLI,
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n\n[target.'cfg(unix)'.dependencies]\natomos-cargo-workspace = { workspace = true }\n",
                ),
                EPOCH,
                READER,
                TOOL_CRATE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/Cargo.toml",
                line: 0,
                says: "atomos-engine links atomos-cargo-workspace under [dependencies], and a release ships it (atomos-cli -> atomos-engine -> atomos-cargo-workspace):",
            }]),
        },
        Breaker {
            name: "TOML's reading linked by a crate a shipped program links",
            files: &[
                ROOT_OF_FIVE,
                SET,
                CLI,
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n\n[dependencies]\ntoml = { workspace = true }\n",
                ),
                EPOCH,
                READER,
                TOOL_CRATE,
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/Cargo.toml",
                line: 0,
                says: "atomos-engine links toml under [dependencies], and a release ships it (atomos-cli -> atomos-engine): toml is a reading of TOML, which ci/dependencies.tsv keeps",
            }]),
        },
        Breaker {
            name: "the PDF interpreter linked by a crate a shipped program links before M22.402",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-cli\", \"crates/atomos-engine\", \
                     \"crates/atomos-pdf-interpret\"]\n\n[workspace.dependencies]\n\
                     atomos-engine = { path = \"crates/atomos-engine\" }\n\
                     atomos-pdf-interpret = { path = \"crates/atomos-pdf-interpret\" }\n",
                ),
                SET,
                CLI,
                (
                    "crates/atomos-engine/Cargo.toml",
                    "[package]\nname = \"atomos-engine\"\n\n[dependencies]\natomos-pdf-interpret = { workspace = true }\n",
                ),
                (
                    "crates/atomos-pdf-interpret/Cargo.toml",
                    "[package]\nname = \"atomos-pdf-interpret\"\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-engine/Cargo.toml",
                line: 0,
                says: "atomos-engine links atomos-pdf-interpret under [dependencies], and a release ships it (atomos-cli -> atomos-engine -> atomos-pdf-interpret):",
            }]),
        },
        Breaker {
            name: "a release set that is not there",
            files: &[ROOT_OF_FIVE, CLI, EPOCH, READER, TOOL_CRATE],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-epoch/data/release-set.tsv",
                line: 0,
                says: "is not in the index, so nothing says which programs a release ships: `cargo xtask build features` writes it",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the cache epochs' crate a build dependency, the reader a development dependency, \
               and both with TOML's reading in the tool the release is made with",
        files: &[
            ROOT_OF_FIVE,
            SET,
            CLI,
            (
                "crates/atomos-engine/Cargo.toml",
                "[package]\nname = \"atomos-engine\"\n\n[build-dependencies]\nepochs = { workspace = true }\n\n\
                 [dev-dependencies]\natomos-cargo-workspace = { workspace = true }\ntoml = { workspace = true }\n",
            ),
            EPOCH,
            READER,
            TOOL_CRATE,
        ],
        links: &[],
    }]),
};

#[cfg(test)]
mod tests {
    use super::{RULE, shipped};

    /// Verifies: REQ-DEP-2. Technique: example-based, one breaker a way.
    /// Oracle: specification (CONTRIBUTING §5, decisions 0200 and 0252).
    /// Each edge onto a crate no shipped program links is said at the
    /// manifest that makes it, with the way from the program, and the
    /// set's absence is said where the set belongs.
    #[test]
    fn each_edge_a_shipped_program_may_not_make_is_said_with_its_way() {
        let said = |case: usize| -> Vec<(String, String)> {
            (RULE.check)(&RULE.breakers.all()[case].tree())
                .into_iter()
                .map(|finding| (finding.path, finding.message))
                .collect()
        };
        let epoch = said(0);
        assert_eq!(epoch.len(), 1, "{epoch:?}");
        assert_eq!(epoch[0].0, "crates/atomos-engine/Cargo.toml");
        assert!(
            epoch[0].1.starts_with(
                "atomos-engine links atomos-epoch under [dependencies], and a release ships it \
                 (atomos-cli -> atomos-engine -> atomos-epoch): atomos-epoch is what the build \
                 scripts share"
            ),
            "{epoch:?}"
        );
        let reader = said(1);
        assert_eq!(reader.len(), 1, "{reader:?}");
        assert!(
            reader[0]
                .1
                .contains("(atomos-cli -> atomos-engine -> atomos-cargo-workspace)"),
            "{reader:?}"
        );
        let toml = said(2);
        assert_eq!(toml.len(), 1, "{toml:?}");
        assert!(
            toml[0].1.starts_with(
                "atomos-engine links toml under [dependencies], and a release ships it \
                 (atomos-cli -> atomos-engine): toml is a reading of TOML"
            ),
            "{toml:?}"
        );
        let interpreter = said(3);
        assert_eq!(interpreter.len(), 1, "{interpreter:?}");
        assert!(
            interpreter[0].1.starts_with(
                "atomos-engine links atomos-pdf-interpret under [dependencies], and a release \
                 ships it (atomos-cli -> atomos-engine -> atomos-pdf-interpret): \
                 atomos-pdf-interpret is the PDF interpreter, which links atomos-pdf-image's \
                 codecs, until roadmap M22.402 is done"
            ),
            "{interpreter:?}"
        );
        let absent = said(4);
        assert_eq!(absent.len(), 1, "{absent:?}");
        assert_eq!(absent[0].0, "crates/atomos-epoch/data/release-set.tsv");
    }

    /// Verifies: REQ-DEP-2. Technique: partition. Oracle: specification
    /// (CONTRIBUTING §5: what a build script links is not shipped; a
    /// package of the set that is no member is the `deps` stage's job
    /// `derived` to say).
    /// TOML's reading under a shipped crate's build dependencies is no
    /// finding, and a package the set ships that is no member is passed
    /// over.
    #[test]
    fn a_build_script_s_reading_of_toml_and_a_package_no_member_say_nothing() {
        let mut tree = RULE.passers.all()[0].tree();
        tree.insert(
            "crates/atomos-engine/Cargo.toml",
            "[package]\nname = \"atomos-engine\"\n\n[build-dependencies]\ntoml = { workspace = true }\n",
        );
        assert_eq!((RULE.check)(&tree), []);
        tree.insert(
            super::RELEASE_SET,
            "atomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
             gone\tatomos-gone\tbeside\trelease\t-\tusr/lib/atomos\n",
        );
        assert_eq!((RULE.check)(&tree), []);
    }

    /// Verifies: REQ-DEP-2. Technique: example-based. Oracle: the set's
    /// form as `atomos_ci::release::set::written` writes it.
    /// What ships is every row's package but a tool's, once each.
    #[test]
    fn what_ships_is_every_package_of_the_set_but_a_tool_s() {
        assert_eq!(
            shipped(
                "# a comment\n\natomos\tatomos-cli\tcommand-line\trelease\t-\tusr/lib/atomos\n\
                 atomos-two\tatomos-cli\tbeside\trelease\t-\tusr/lib/atomos\n\
                 atomos-shell\tatomos-shell\tdesktop\trelease\t-\tusr/lib/atomos\n\
                 atomos-manual-build\tatomos-manual-build\trelease-tool\trelease\t-\t-\nshort\n"
            ),
            ["atomos-cli", "atomos-shell"]
        );
    }
}
