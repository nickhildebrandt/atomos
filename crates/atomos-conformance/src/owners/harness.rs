// SPDX-License-Identifier: Apache-2.0

//! Every fuzz target runs its input through the fuzz workspace's one
//! harness (CONTRIBUTING.md \u{a7}7, C-FUZZ-1).
//!
//! The table refuses AFL's loop, its function and its macros, everywhere
//! but the harness, which lowers the process's stack to the fixed size
//! before the loop starts. A target that runs no loop of AFL's at all --
//! whose `main` reads standard input itself -- passes that refusal, and
//! under AFL's fork server would run each input on whatever stack its
//! runner left. So this holds what each target's `main` is: one call of
//! the harness, `atomos_fuzz::run`, `run_with` or `run_on`, written by its
//! path in full, and nothing else; which file may call `run_on` is the
//! table's (Clippy's refusal of the function, granted by file).
//!
//! A target is a Rust file directly in `fuzz/src/bin/`, where cargo finds
//! it with no manifest naming it; a finding's line is the `main` that is
//! something else, or the file's first for a target with none. Cargo would
//! build a folder's `main.rs` there as a target too, and the fuzz stage and
//! the manual count only the files directly in it: so a file in a folder
//! of `fuzz/src/bin/` is found, at its first line, and every target is of
//! the one form every reader of the set reads.

use super::ID;
use crate::syntax;
use crate::{FUZZ_TARGETS, Finding, Tree};

/// The harness's crate, as a target names it.
const HARNESS: &str = "atomos_fuzz";

/// The harness's functions that run a target's input.
const ENTRIES: [&str; 3] = ["run", "run_with", "run_on"];

/// Every fuzz target of `tree` whose `main` is not one call of the harness,
/// every target that is no Rust the rule can read, and every file in a
/// folder of the targets' directory.
pub(super) fn unharnessed(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[FUZZ_TARGETS]) {
        // Under the targets' directory, as `under` gives it.
        let name = path.strip_prefix(FUZZ_TARGETS).unwrap_or(path);
        if name.contains('/') {
            findings.push(Finding {
                path: path.to_owned(),
                line: 1,
                column: 0,
                rule: ID,
                message: format!(
                    "is in a folder of {FUZZ_TARGETS}: cargo builds a folder's main.rs there as \
                     a target, and the fuzz stage and the manual read only the files directly \
                     in it -- write the target as one file, {FUZZ_TARGETS}<name>.rs, and what \
                     it shares in the fuzz project's library (CONTRIBUTING.md \u{a7}7, C-FUZZ-1)"
                ),
            });
            continue;
        }
        if !syntax::is_rust(path) {
            continue;
        }
        let file = match syntax::read(path, bytes, ID) {
            Ok(file) => file,
            Err(unread) => {
                // A file whose tokens do not lex is found once, where the
                // rule reads every file's lifts (`grants`); one that lexes
                // and does not parse, here.
                if syntax::lexed(path, bytes, ID).is_ok() {
                    findings.push(unread);
                }
                continue;
            }
        };
        let main = file.items.iter().find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == "main" => Some(function),
            _ => None,
        });
        let line = match main {
            Some(main) if harnessed(&main.block) => continue,
            Some(main) => syntax::place(main.sig.ident.span()).0,
            None => 1,
        };
        findings.push(Finding {
            path: path.to_owned(),
            line,
            column: 0,
            rule: ID,
            message: format!(
                "is a fuzz target whose main is not one call of the harness: \
                 {HARNESS}::run(exercise), run_with or run_on, so that its input runs on the \
                 one fixed stack whoever runs it (CONTRIBUTING.md \u{a7}7, C-FUZZ-1)"
            ),
        });
    }
    findings
}

/// Whether `block` is one call of the harness and nothing else.
fn harnessed(block: &syn::Block) -> bool {
    let [statement] = block.stmts.as_slice() else {
        return false;
    };
    let syn::Stmt::Expr(syn::Expr::Call(call), _) = statement else {
        return false;
    };
    let syn::Expr::Path(called) = call.func.as_ref() else {
        return false;
    };
    let segments: Vec<String> = called
        .path
        .segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect();
    called.qself.is_none()
        && called.path.leading_colon.is_none()
        && matches!(segments.as_slice(), [harness, entry]
            if harness == HARNESS && ENTRIES.contains(&entry.as_str()))
}
