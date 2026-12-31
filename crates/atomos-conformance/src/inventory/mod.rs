// SPDX-License-Identifier: Apache-2.0

//! The inventory of the tests: what the tree holds of each kind of test,
//! read from the tokens of its files, held to the tables and lists that
//! name it.
//!
//! - [`golden::RULE`], Q-230: every module of atomos-modules has its golden
//!   cases, or is on the golden test's list of those that write nothing of
//!   their own.
//! - [`levels::RULE`], §7: every module of atomos-modules is named by a
//!   test of the crate -- no module without tests.
//! - [`core::RULE`], §7: every file of the core, which `ci/core-paths.tsv`
//!   names, is there, and named once.
//! - [`kinds::RULE`], §7 and M0.17: `docs/test-kinds.md` says of each crate,
//!   kind by kind, what the tree holds -- unit, integration, property and
//!   fuzz tests.
//!
//! Each ports a check of the shell's contract stage that read the text with
//! regular expressions and substring searches; each reads tokens instead,
//! as the compiler does: a comment names nothing, and a name is an
//! identifier whole, never a prefix of a longer one. Each module says where
//! that answers otherwise than the shell did, and with which file. A file a
//! rule must read and cannot -- it does not lex, as the compiler's lexer
//! would refuse it too -- is that rule's one finding: what the file holds
//! could change every other answer, so none is given (fail closed).
//!
//! A module of atomos-modules, which two of the rules read alike, is a Rust
//! file under `crates/atomos-modules/src/` that declares its id among its
//! own items: `pub const ID: ModuleId = ModuleId::new("<id>");` -- the type
//! as it is written, the value the one way a module's identity is made
//! (atomos-modulekit's `ModuleId`), its argument a string literal.

pub(crate) mod core;
pub(crate) mod golden;
pub(crate) mod kinds;
pub(crate) mod levels;

use crate::flat::{Delimiter, Stream, Token};
use crate::syntax::{self, is_punct, place};
use crate::{Finding, Tree};

/// Where the modules of atomos-modules are.
const MODULES: &str = "crates/atomos-modules/src/";

/// A module of atomos-modules.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Module {
    /// Its file, from the root.
    path: String,
    /// Its id, as its `ID` says it.
    id: String,
    /// Its path within the crate, `atomos_modules::<name>`: the file's
    /// path under `src/` -- a `mod.rs` its directory's.
    name: Vec<String>,
    /// The line and column of its `ID`.
    place: (usize, usize),
    /// Whether it is a builder the build facility alone runs, its `ID`
    /// `ModuleId::builder("<id>")`, which no image composes.
    builder: bool,
}

/// Every module of atomos-modules `tree` holds, in the order of their
/// paths, and the findings of `rule` for each file under the modules'
/// directory that it cannot read.
fn modules(tree: &Tree, rule: &'static str) -> (Vec<Module>, Vec<Finding>) {
    let mut modules = Vec::new();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[MODULES]) {
        if !syntax::is_rust(path) {
            continue;
        }
        match syntax::lexed(path, bytes, rule) {
            Err(unread) => findings.push(unread),
            Ok((_, tokens)) => {
                if let Some((id, place, builder)) = declared_id(tokens.stream()) {
                    modules.push(Module {
                        path: path.to_owned(),
                        id,
                        name: module_name(path),
                        place,
                        builder,
                    });
                }
            }
        }
    }
    (modules, findings)
}

/// The id the file's own items declare, `pub const ID: <type> =
/// ModuleId::new("<id>");` -- or `ModuleId::builder("<id>")`, a builder's --
/// the place of its `ID`, and whether it is a builder's; none where no item
/// of the file's own does.
fn declared_id(tokens: Stream<'_>) -> Option<(String, (usize, usize), bool)> {
    let items: Vec<Token<'_>> = tokens.into_iter().collect();
    items.iter().enumerate().find_map(|(at, token)| {
        let declares = matches!(token, Token::Ident(word) if word == "pub")
            && matches!(items.get(at + 1), Some(Token::Ident(word)) if word == "const")
            && matches!(items.get(at + 2), Some(Token::Ident(word)) if word == "ID")
            && is_punct(items.get(at + 3), ':');
        if !declares {
            return None;
        }
        // Its type to the `=`, then the value, then the `;`.
        let assigned = (at + 4..items.len())
            .find(|&each| is_punct(items.get(each), '=') || is_punct(items.get(each), ';'))?;
        // `ModuleId::new("<id>")` or `ModuleId::builder("<id>")`, then the
        // `;`.
        let builder =
            matches!(items.get(assigned + 4), Some(Token::Ident(word)) if word == "builder");
        let made = matches!(items.get(assigned + 1), Some(Token::Ident(word)) if word == "ModuleId")
            && is_punct(items.get(assigned + 2), ':')
            && is_punct(items.get(assigned + 3), ':')
            && (builder
                || matches!(items.get(assigned + 4), Some(Token::Ident(word)) if word == "new"))
            && is_punct(items.get(assigned + 6), ';');
        if !is_punct(items.get(assigned), '=') || !made {
            return None;
        }
        let Some(Token::Group(argument)) = items.get(assigned + 5) else {
            return None;
        };
        if argument.delimiter() != Delimiter::Parenthesis {
            return None;
        }
        let mut inside = argument.stream().into_iter();
        let id = syntax::string_value(&inside.next()?)?;
        if inside.next().is_some() {
            return None;
        }
        Some((id, place(items[at + 2].span()), builder))
    })
}

/// The path within atomos-modules of the module in the file at `path`: its
/// path under `src/` without `.rs`, a `mod.rs` its directory's.
fn module_name(path: &str) -> Vec<String> {
    let within = path.strip_prefix(MODULES).unwrap_or(path);
    let stem = within.strip_suffix(".rs").unwrap_or(within);
    let mut name: Vec<String> = stem.split('/').map(str::to_owned).collect();
    if name.last().is_some_and(|last| last == "mod") {
        name.pop();
    }
    name
}

#[cfg(test)]
mod tests {
    use super::{Module, module_name, modules};
    use crate::Tree;

    /// Verifies: REQ-CI-42. Technique: partition (a module at the top, one
    /// in a directory's `mod.rs`, one under a raw string, one indented in an
    /// inline module, one of another visibility, one whose value is no
    /// string, three whose `ModuleId::new` is handed its id bare, in brackets
    /// or beside a second, a file that does not lex, a file that is no Rust).
    /// Oracle: specification -- a module declares `pub const ID: ModuleId =
    /// ModuleId::new("<id>");` among its own items.
    #[test]
    fn a_module_is_a_file_whose_own_items_declare_its_id_as_a_string() {
        let mut tree = Tree::new();
        let files: &[(&str, &str)] = &[
            (
                "crates/atomos-modules/src/time.rs",
                "//! Time.\n\npub const ID: ModuleId = ModuleId::new(\"time\");\n",
            ),
            (
                "crates/atomos-modules/src/backup/mod.rs",
                "pub const ID: ModuleId = ModuleId::new(r#\"backup\"#);\n",
            ),
            (
                "crates/atomos-modules/src/ovmf.rs",
                "pub const ID: ModuleId = ModuleId::builder(\"ovmf\");\n",
            ),
            (
                "crates/atomos-modules/src/raw.rs",
                "const DOC: &str = r#\"\npub const ID: ModuleId = ModuleId::new(\"raw\");\n\"#;\n",
            ),
            (
                "crates/atomos-modules/src/inner.rs",
                "mod inner {\n    pub const ID: ModuleId = ModuleId::new(\"inner\");\n}\n",
            ),
            (
                "crates/atomos-modules/src/crate_only.rs",
                "pub(crate) const ID: &str = \"crate-only\";\n",
            ),
            (
                "crates/atomos-modules/src/computed.rs",
                "pub const ID: &str = \"plain\";\npub const ID: ModuleId = ModuleId::new(concat!(\"a\", \"b\"));\npub const ID: ModuleId;\n",
            ),
            (
                "crates/atomos-modules/src/argued.rs",
                "pub const ID: ModuleId = ModuleId::new \"bare\";\n\
                 pub const ID: ModuleId = ModuleId::new[\"square\"];\n\
                 pub const ID: ModuleId = ModuleId::new(\"one\", \"two\");\n",
            ),
            (
                "crates/atomos-modules/src/byte.rs",
                "pub const ID: &[u8] = b\"byte\";\npub const ID",
            ),
            ("crates/atomos-modules/src/broken.rs", "fn f() { \"open }\n"),
            (
                "crates/atomos-modules/src/notes.txt",
                "pub const ID: ModuleId = ModuleId::new(\"x\");",
            ),
            (
                "crates/atomos-other/src/lib.rs",
                "pub const ID: ModuleId = ModuleId::new(\"other\");",
            ),
        ];
        for (path, text) in files {
            tree.insert(*path, *text);
        }
        let (found, unread) = modules(&tree, "\u{a7}0");
        assert_eq!(
            found,
            [
                Module {
                    path: "crates/atomos-modules/src/backup/mod.rs".to_owned(),
                    id: "backup".to_owned(),
                    name: vec!["backup".to_owned()],
                    place: (1, 11),
                    builder: false,
                },
                Module {
                    path: "crates/atomos-modules/src/ovmf.rs".to_owned(),
                    id: "ovmf".to_owned(),
                    name: vec!["ovmf".to_owned()],
                    place: (1, 11),
                    builder: true,
                },
                Module {
                    path: "crates/atomos-modules/src/time.rs".to_owned(),
                    id: "time".to_owned(),
                    name: vec!["time".to_owned()],
                    place: (3, 11),
                    builder: false,
                },
            ]
        );
        let unread: Vec<String> = unread.iter().map(|finding| finding.path.clone()).collect();
        assert_eq!(unread, ["crates/atomos-modules/src/broken.rs"]);
    }

    /// Verifies: REQ-CI-42. Technique: partition. Oracle: specification --
    /// the Rust reference's module paths: a file's path under `src/`, a
    /// `mod.rs` its directory's.
    #[test]
    fn a_module_s_name_is_its_path_under_the_source_as_the_compiler_names_it() {
        assert_eq!(module_name("crates/atomos-modules/src/time.rs"), ["time"]);
        assert_eq!(
            module_name("crates/atomos-modules/src/systemd/mod.rs"),
            ["systemd"]
        );
        assert_eq!(
            module_name("crates/atomos-modules/src/systemd/mounts.rs"),
            ["systemd", "mounts"]
        );
    }
}
