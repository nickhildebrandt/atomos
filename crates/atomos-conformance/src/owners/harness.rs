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
//! A target is a Rust file directly under `fuzz/targets/`, as the fuzz
//! manifest's `[[bin]]` entries name them; a finding's line is the `main`
//! that is something else, or the file's first for a target with none.

use super::PARAGRAPH;
use crate::syntax;
use crate::{Finding, Tree};

/// Where the fuzz targets are.
pub(super) const TARGETS: &str = "fuzz/targets/";

/// The harness's crate, as a target names it.
const HARNESS: &str = "atomos_fuzz";

/// The harness's functions that run a target's input.
const ENTRIES: [&str; 3] = ["run", "run_with", "run_on"];

/// Every fuzz target of `tree` whose `main` is not one call of the harness,
/// and every target that is no Rust the rule can read.
pub(super) fn unharnessed(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[TARGETS]) {
        // Under the targets' directory, as `under` gives it.
        let name = path.strip_prefix(TARGETS).unwrap_or(path);
        if name.contains('/') || !syntax::is_rust(path) {
            continue;
        }
        let file = match syntax::read(path, bytes, PARAGRAPH) {
            Ok(file) => file,
            Err(unread) => {
                // A file whose tokens do not lex is found once, where the
                // rule reads every file's lifts (`grants`); one that lexes
                // and does not parse, here.
                if syntax::lexed(path, bytes, PARAGRAPH).is_ok() {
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
            rule: PARAGRAPH,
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
