// SPDX-License-Identifier: Apache-2.0

//! Names in a crate's folder (CONTRIBUTING §5d, "A crate's folder"): a
//! program is named as its crate, and a Rust source file's name is
//! `snake_case`, as the module it is.

use super::{CRATES, crates};
use crate::manifests::{ROOT, finding};
use crate::syntax;
use crate::{Case, Class, Finding, Reach, Reads, Rule, Set, Tree};

/// The program names' rule's id.
const PROGRAM: &str = "C-NAMES-5";

/// The file names' rule's id.
const FILE: &str = "C-NAMES-6";

/// The programs named otherwise than their crate, each with its crate and
/// why.
const PROGRAMS: &[(&str, &str, &str)] = &[
    (
        "atomos-cli",
        "atomos",
        "the command a person types is atomos, the product's own name (§6b)",
    ),
    (
        "atomos-drawing-tablets",
        "atomos-tablet-group",
        "the program udev starts for a tablet, which writes the group's line its rule \
         imports (installed/80-atomos-tablet-group.rules): it answers one question of the \
         crate's facts, not the crate's whole (roadmap M22.705)",
    ),
    (
        "atomos-jq",
        "jq",
        "the command people and their scripts call is jq, the command-line processor of JSON it adopts (roadmap M24.46)",
    ),
    (
        "atomos-uefi",
        "atomos-stub",
        "the UKI's stub the firmware starts, named for what it is in a UKI: the crate is the \
         firmware's interface the stub is built on, as the stub's own library would take its \
         path in rustdoc",
    ),
];

/// The folders of `tests/` whose files are another's: inputs and outputs,
/// which name what they stand for.
const DATA: [&str; 2] = ["tests/fixtures/", "tests/golden/"];

/// C-NAMES-5: every program a crate declares is named as its crate, or as
/// [`PROGRAMS`] names it.
fn programs(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for member in crates(tree) {
        let package = member.declared.package.as_str();
        let declared = member
            .manifest
            .get("bin")
            .and_then(toml::Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        for program in declared
            .iter()
            .filter_map(|program| program.get("name").and_then(toml::Value::as_str))
        {
            let named = program == package
                || PROGRAMS
                    .iter()
                    .any(|(owner, name, _)| *owner == package && *name == program);
            if !named {
                found.push(finding(
                    &member.path("Cargo.toml"),
                    0,
                    PROGRAM,
                    format!(
                        "{package} declares the program {program}: a program is named as its crate"
                    ),
                ));
            }
        }
    }
    found
}

/// C-NAMES-6: every Rust source file of a crate, outside its tests' inputs
/// and outputs, is named in `snake_case`.
fn files(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    for member in crates(tree) {
        for (within, _) in &member.files {
            if !syntax::is_rust(within) || DATA.iter().any(|data| within.starts_with(data)) {
                continue;
            }
            let name = within.rsplit('/').next().unwrap_or(within);
            let stem = name.strip_suffix(".rs").unwrap_or(name);
            let snake = stem
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
            if !snake {
                found.push(finding(
                    &member.path(within),
                    0,
                    FILE,
                    format!("{name} is no snake_case name: a source file is named as its module"),
                ));
            }
        }
    }
    found
}

/// The cases' workspace.
const WORKSPACE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-cli\"]\n",
);

/// A library.
const ALPHA: (&str, &str) = (
    "crates/atomos-alpha/Cargo.toml",
    "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n",
);

/// The command line, its program `atomos`.
const CLI: (&str, &str) = (
    "crates/atomos-cli/Cargo.toml",
    "[package]\nname = \"atomos-cli\"\n\n[package.metadata.atomos]\ndomain = \"cli\"\n\n\
     [[bin]]\nname = \"atomos\"\npath = \"src/main.rs\"\n",
);

/// C-NAMES-5.
pub(crate) const PROGRAMS_NAMED: Rule = Rule {
    id: PROGRAM,
    paragraph: "§5d, a crate's folder",
    holds: "every program is named as its crate, the command line's atomos alone named otherwise",
    // Each declared program matched to its crate's name.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: programs,
    breakers: &[Case {
        name: "a program named otherwise than its crate",
        files: &[
            WORKSPACE,
            (
                "crates/atomos-alpha/Cargo.toml",
                "[package]\nname = \"atomos-alpha\"\n\n[package.metadata.atomos]\ndomain = \"foundation\"\n\n\
                 [[bin]]\nname = \"alpha\"\npath = \"src/main.rs\"\n",
            ),
            CLI,
        ],
        links: &[],
    }],
    passers: &[Case {
        name: "a program named as its crate, a library, and the command line's atomos",
        files: &[
            (
                ROOT,
                "[workspace]\nmembers = [\"crates/atomos-alpha\", \"crates/atomos-beta\", \"crates/atomos-cli\"]\n",
            ),
            ALPHA,
            (
                "crates/atomos-beta/Cargo.toml",
                "[package]\nname = \"atomos-beta\"\n\n[package.metadata.atomos]\ndomain = \"machine\"\n\n\
                 [[bin]]\nname = \"atomos-beta\"\npath = \"src/main.rs\"\n",
            ),
            CLI,
        ],
        links: &[],
    }],
};

/// C-NAMES-6.
pub(crate) const FILES_NAMED: Rule = Rule {
    id: FILE,
    paragraph: "§5d, a crate's folder",
    holds: "every Rust source file of a crate is named in snake_case, as its module",
    // Each file's name matched to the module form.
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[ROOT, CRATES],
    reads: Reads::Text,
    check: files,
    breakers: &[
        Case {
            name: "a module's file in camel case",
            files: &[WORKSPACE, ALPHA, ("crates/atomos-alpha/src/Reading.rs", "")],
            links: &[],
        },
        Case {
            name: "a test target's file in kebab case",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-alpha/tests/read-all.rs", ""),
            ],
            links: &[],
        },
        Case {
            name: "a module's file with a dot in its name",
            files: &[
                WORKSPACE,
                ALPHA,
                ("crates/atomos-alpha/src/reading.v2.rs", ""),
            ],
            links: &[],
        },
    ],
    passers: &[Case {
        name: "modules, a test target and a build script in snake case, and a fixture of another's naming",
        files: &[
            WORKSPACE,
            ALPHA,
            ("crates/atomos-alpha/build.rs", ""),
            ("crates/atomos-alpha/src/lib.rs", ""),
            ("crates/atomos-alpha/src/reading_2/mod.rs", ""),
            ("crates/atomos-alpha/tests/suite/main.rs", ""),
            ("crates/atomos-alpha/tests/fixtures/upstream/Lexer.rs", ""),
            ("crates/atomos-alpha/tests/golden/plain/Out.rs", ""),
            ("crates/atomos-alpha/data/table.tsv", ""),
        ],
        links: &[],
    }],
};
