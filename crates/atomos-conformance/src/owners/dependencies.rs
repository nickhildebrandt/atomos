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
//!
//! A manifest is read as Cargo reads it, as TOML ([`manifests::toml_of`]),
//! every spelling the format allows, and its dependencies as the other
//! rules of manifests read them ([`manifests::entries`]): each table of
//! dependencies, the crate's own and each target's, the root's
//! `[workspace.dependencies]`, and every `[patch]` and `[replace]` entry. A
//! manifest that is no TOML is a finding, at the line where its reading
//! stopped. A finding's line is where the path is written, as a string of
//! the manifest's text.

use super::PARAGRAPH;
use crate::manifests::{self, DEPENDENCY_TABLES};
use crate::{Finding, Tree};

/// The manifest at the repository's root.
pub(super) const ROOT: &str = "Cargo.toml";

/// Where the workspace's crates are.
const CRATES: &str = "crates/";

/// Every dependency in a manifest of `tree` whose `path` names no crate of
/// the workspace, at its line, and every manifest that is no TOML.
pub(super) fn outside(tree: &Tree) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[ROOT, CRATES, "fuzz/"]) {
        let directory = match path.rsplit_once('/') {
            Some((directory, "Cargo.toml")) => directory,
            None if path == ROOT => "",
            _ => continue,
        };
        let manifest = match manifests::toml_of(tree, path, PARAGRAPH) {
            Ok(manifest) => manifest,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let text = String::from_utf8_lossy(bytes);
        let mut said: Vec<&str> = Vec::new();
        let mut found = Vec::new();
        for target in paths(&manifest) {
            if within(directory, target, tree) {
                continue;
            }
            let before = said.iter().filter(|earlier| **earlier == target).count();
            let line = written(&text, target).get(before).copied().unwrap_or(0);
            said.push(target);
            found.push(Finding {
                path: path.to_owned(),
                line,
                column: 0,
                rule: PARAGRAPH,
                message: format!(
                    "depends on the path {target}, which is no crate of the workspace under \
                     {CRATES}: deny.toml lets a path dependency go without a version \
                     (allow-wildcard-paths) for the workspace's own crates alone"
                ),
            });
        }
        // In the order of the manifest's lines, which TOML's tables do not
        // keep.
        found.sort_by_key(|finding| finding.line);
        findings.extend(found);
    }
    findings
}

/// The `path` of every dependency `manifest` declares: in each table of
/// dependencies, the crate's own and each target's; in the workspace's
/// `[workspace.dependencies]`; and in each `[patch.<source>]` and in
/// `[replace]`.
fn paths(manifest: &toml::Table) -> Vec<&str> {
    fn table(value: Option<&toml::Value>) -> Option<&toml::Table> {
        value.and_then(toml::Value::as_table)
    }
    let mut entries = manifests::entries(manifest, &DEPENDENCY_TABLES);
    let workspace = table(manifest.get("workspace"));
    let sources = table(manifest.get("patch"))
        .into_iter()
        .flat_map(toml::Table::values)
        .filter_map(toml::Value::as_table);
    for listed in table(workspace.and_then(|workspace| workspace.get("dependencies")))
        .into_iter()
        .chain(sources)
        .chain(table(manifest.get("replace")))
    {
        entries.extend(listed.iter().map(|(key, value)| (key.as_str(), value)));
    }
    entries
        .into_iter()
        .filter_map(|(_, value)| value.get("path").and_then(toml::Value::as_str))
        .collect()
}

/// The lines, from one, of `text` where `target` is written as a string:
/// in either quotes, or with a basic string's escapes.
fn written(text: &str, target: &str) -> Vec<usize> {
    let escaped = target.replace('\\', "\\\\").replace('"', "\\\"");
    let forms = [
        format!("\"{escaped}\""),
        format!("'{target}'"),
        format!("\"\"\"{target}\"\"\""),
    ];
    text.lines()
        .enumerate()
        .filter(|(_, line)| forms.iter().any(|form| line.contains(form.as_str())))
        .map(|(index, _)| index + 1)
        .collect()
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
