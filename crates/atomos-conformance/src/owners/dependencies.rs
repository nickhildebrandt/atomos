// SPDX-License-Identifier: Apache-2.0

//! The path dependencies `deny.toml` lets go without a version: the
//! workspace's own crates, and no other.
//!
//! The table's bans hold the fuzz targets' graph too, and the fuzz crate
//! depends on the workspace's crates by their paths, with no version, which
//! cargo-deny's `wildcards = "deny"` refuses as a wildcard. `deny.toml`
//! sets `allow-wildcard-paths`, which lets a path dependency of a crate
//! never published go without one; this holds that to what it is for
//! (\u{a7}4): every `path` of a dependency in a manifest of the repository --
//! its root's, a crate's, the fuzz targets' -- names a crate of the
//! workspace, a directory under `crates/` with its manifest, and nothing
//! outside the repository or beside its crates.

use super::PARAGRAPH;
use crate::{Finding, Tree};

/// The manifest at the repository's root.
pub(super) const ROOT: &str = "Cargo.toml";

/// Where the workspace's crates are.
const CRATES: &str = "crates/";

/// The tables a target of a crate is described in, whose `path` is a source
/// file's and no dependency's.
const TARGETS: [&str; 5] = ["lib", "bin", "test", "bench", "example"];

/// Every dependency in a manifest of `tree` whose `path` names no crate of
/// the workspace, at its line. Every key `path` is a dependency's but a
/// target's (`[lib]`, `[[bin]]`, `bin = [{ .. }]`, `lib.path`) and a
/// dependency on a crate named `path` itself, however the table's header
/// or the key is written -- spaced, quoted, dotted, after a comment.
pub(super) fn outside(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[ROOT, CRATES, "fuzz/"]) {
        let directory = match path.rsplit_once('/') {
            Some((directory, "Cargo.toml")) => directory,
            None if path == ROOT => "",
            _ => continue,
        };
        let text = String::from_utf8_lossy(bytes);
        let mut table: Vec<String> = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let code = uncommented(line).trim();
            if code.starts_with('[') {
                table = keys(code.trim_matches(['[', ']']));
                continue;
            }
            let key = keys(code.split_once('=').map_or(code, |(key, _)| key));
            let within_table = table.iter().chain(&key);
            if within_table
                .clone()
                .next()
                .is_some_and(|first| TARGETS.contains(&first.as_str()))
            {
                continue;
            }
            // A crate named `path`, its version the value.
            let named_path = key == ["path"]
                && table
                    .last()
                    .is_some_and(|last| last.ends_with("dependencies"))
                || key == ["path"] && table.len() == 2 && table[0] == "patch";
            for (at, target) in paths(code) {
                if named_path && at == 0 || within(directory, target, tree) {
                    continue;
                }
                findings.push(Finding {
                    path: path.to_owned(),
                    line: index + 1,
                    column: 0,
                    rule: PARAGRAPH,
                    message: format!(
                        "depends on the path {target}, which is no crate of the workspace \
                         under {CRATES}: deny.toml lets a path dependency go without a \
                         version (allow-wildcard-paths) for the workspace's own crates \
                         alone"
                    ),
                });
            }
        }
    }
    findings
}

/// `line` without its comment: up to a `#` outside a string.
fn uncommented(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (at, character) in line.char_indices() {
        match (quote, character) {
            (Some('"'), '\\') if !escaped => {
                escaped = true;
                continue;
            }
            (Some(open), _) if character == open && !escaped => quote = None,
            (None, '"' | '\'') => quote = Some(character),
            (None, '#') => return &line[..at],
            _ => {}
        }
        escaped = false;
    }
    line
}

/// A key or a header as its parts, `.` between them, each without its
/// quotes and spaces: `target.'cfg(unix)'.dependencies` as `target`,
/// `cfg(unix)`, `dependencies`.
fn keys(written: &str) -> Vec<String> {
    written
        .split('.')
        .map(|part| {
            part.chars()
                .filter(|character| !matches!(character, ' ' | '\t' | '"' | '\''))
                .collect::<String>()
        })
        .filter(|part| !part.is_empty())
        .collect()
}

/// The values of the keys `path` in a manifest's `code`, each with where
/// its key starts: `{ path = ".." }`, a table's `path = ".."`, a dotted
/// `x.path = ".."`, a quoted `"path" = ".."`, in either quotes, three of
/// each too.
fn paths(code: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(found_at) = code[from..].find("path") {
        let at = from + found_at;
        from = at + "path".len();
        let before = code[..at].chars().next_back();
        let mut after = code[from..].chars().peekable();
        let quoted = before.filter(|character| matches!(character, '"' | '\''));
        if before.is_some_and(|character| {
            !matches!(character, ' ' | '\t' | '{' | ',' | '.' | '"' | '\'')
        }) || quoted.is_some_and(|quote| after.peek() != Some(&quote))
        {
            continue;
        }
        let rest = code[from + quoted.map_or(0, char::len_utf8)..].trim_start();
        let Some(value) = rest.strip_prefix('=').map(str::trim_start) else {
            continue;
        };
        let start = if quoted.is_some() { at - 1 } else { at };
        if let Some(target) = string(value) {
            found.push((start, target));
        }
    }
    found
}

/// The string `value` begins with, in any of TOML's four quotings.
fn string(value: &str) -> Option<&str> {
    ["\"\"\"", "\'\'\'", "\"", "\'"]
        .into_iter()
        .find_map(|quote| {
            let (target, _) = value.strip_prefix(quote)?.split_once(quote)?;
            Some(target)
        })
}

/// Whether `target`, written in the manifest of `directory`, is a crate of
/// the workspace: `crates/<name>`, whose manifest `tree` holds.
fn within(directory: &str, target: &str, tree: &Tree) -> bool {
    if target.starts_with('/') {
        return false;
    }
    let mut parts: Vec<&str> = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return false;
                }
            }
            part => parts.push(part),
        }
    }
    matches!(parts.as_slice(), ["crates", name] if tree.file(&format!("{CRATES}{name}/Cargo.toml")).is_some())
}
