// SPDX-License-Identifier: Apache-2.0

//! One module, one identifier (CONTRIBUTING §5d, "The tree"): an atomos
//! module of `atomos-modules` -- a source that declares its identifier,
//! `pub const ID: ModuleId = ModuleId::new("<id>")` -- is the file or the
//! folder its identifier names, `-` written `_` as Rust needs it:
//! `src/<id>.rs` or `src/<id>/mod.rs`. Its page, `docs/modules/<id>.md`, is held by §8's
//! rule of the module pages, which reads the same identifier
//! ([`crate::documents`]).

use super::{CRATES, by_path, crates, owed};
use crate::documents::module;
use crate::manifests::{ROOT, finding};
use crate::syntax;
use crate::{Admitted, Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id.
const MODULE: &str = "C-MODULES-3";

/// The crate of the atomos modules.
const MODULES: &str = "atomos-modules";

/// The breaches the tree still holds: the two modules roadmap M3.90
/// renames.
pub(crate) const DEBTS: &[Admitted] = &[
    Admitted {
        subject: "crates/atomos-modules/src/systemd/mod.rs",
        why: "the module systemd-unit, whose folder M3.90 renames systemd_unit/ with the \
              callers of every module, in the quiet window after the move",
        row: "M3.90",
        until: "2027-01-03",
        granted: None,
    },
    Admitted {
        subject: "crates/atomos-modules/src/systemfile.rs",
        why: "the module system-file, whose file M3.90 renames system_file.rs with the callers \
              of every module, in the quiet window after the move",
        row: "M3.90",
        until: "2027-01-03",
        granted: None,
    },
];

/// C-MODULES-3: every module's source is the file or folder its identifier
/// names.
fn identified(tree: &Tree) -> Vec<Finding> {
    owed(breaches(tree), DEBTS)
}

/// Every module of `tree` in a file its identifier does not name, debts or
/// none, each with its path as its subject.
pub(crate) fn breaches(tree: &Tree) -> Vec<(String, Finding)> {
    let mut found = Vec::new();
    for member in crates(tree)
        .iter()
        .filter(|member| member.declared.package == MODULES)
    {
        for (within, bytes) in &member.files {
            let Some(source) = within.strip_prefix("src/") else {
                continue;
            };
            if !syntax::is_rust(source) {
                continue;
            }
            let path = member.path(within);
            let id = match module(&path, bytes, MODULE) {
                Ok(read) => read.id,
                Err(unread) => {
                    found.push(unread);
                    continue;
                }
            };
            let Some((id, line)) = id else {
                continue;
            };
            let stem = id.replace('-', "_");
            let file = format!("{stem}.rs");
            let folder = format!("{stem}/mod.rs");
            if source != file && source != folder {
                found.push(finding(
                    &path,
                    line,
                    MODULE,
                    format!(
                        "the module {id} is src/{source}: a module is the file or the folder \
                         its identifier names, src/{file} or src/{folder}"
                    ),
                ));
            }
        }
    }
    by_path(found)
}

/// The cases' workspace.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/atomos-modules\"]\n");

/// The crate of the modules.
const MANIFEST: (&str, &str) = (
    "crates/atomos-modules/Cargo.toml",
    "[package]\nname = \"atomos-modules\"\n\n[package.metadata.atomos]\ndomain = \"build\"\n",
);

/// Its root.
const ROOT_SOURCE: (&str, &str) = (
    "crates/atomos-modules/src/lib.rs",
    "pub mod system_file;\npub mod kernel;\n",
);

/// C-MODULES-3.
pub(crate) const IDENTIFIED: Rule = Rule {
    id: MODULE,
    paragraph: "§5d, the tree",
    holds: "every atomos module is the file or the folder its identifier names",
    // Each module's identifier matched to its file.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Rust,
    check: identified,
    breakers: &[
        Case {
            name: "a module in a file its identifier does not name",
            files: &[
                WORKSPACE,
                MANIFEST,
                ROOT_SOURCE,
                (
                    "crates/atomos-modules/src/systemfiles.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"system-file\");\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a module in a folder its identifier does not name",
            files: &[
                WORKSPACE,
                MANIFEST,
                ROOT_SOURCE,
                (
                    "crates/atomos-modules/src/linux/mod.rs",
                    "pub const ID: ModuleId = ModuleId::new(\"kernel\");\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a source of the modules that is no Rust",
            files: &[
                WORKSPACE,
                MANIFEST,
                ROOT_SOURCE,
                (
                    "crates/atomos-modules/src/kernel/mod.rs",
                    "pub const ID: ModuleId = \n",
                ),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "a module in its file, one in its folder, and a source of no module",
        files: &[
            WORKSPACE,
            MANIFEST,
            ROOT_SOURCE,
            (
                "crates/atomos-modules/src/system_file.rs",
                "pub const ID: ModuleId = ModuleId::new(\"system-file\");\n",
            ),
            (
                "crates/atomos-modules/src/kernel/mod.rs",
                "pub const ID: ModuleId = ModuleId::new(\"kernel\");\nmod tests;\n",
            ),
            ("crates/atomos-modules/src/kernel/tests.rs", "fn f() {}\n"),
            ("crates/atomos-modules/data/limits.tsv", "a\n"),
            ("crates/atomos-modules/src/units.tsv", "a\n"),
        ],
        links: &[],
    }],
};
