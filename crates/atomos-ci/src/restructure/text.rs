// SPDX-License-Identifier: Apache-2.0

//! The paths and names a file's text says, rewritten by a map: the rules of
//! the move (research `repo-structure.md` §6.2, rules R and P).
//!
//! The text is read as runs of the characters a path is written in --
//! letters, digits, `_`, `.`, `-` and `/` -- each a *token*. A token is
//! read in one of three ways, the first that applies:
//!
//! - **Relative (rule R).** A token that climbs (`../`, or `/../` right
//!   after a quote or a brace, as `concat!(env!("CARGO_MANIFEST_DIR"),
//!   "/../../Cargo.lock")` and `format!("{}/../x", ...)` write it), and a
//!   token that a context says is a path relative to a place without
//!   climbing: a Markdown link's target, a manifest's `path =`, `build =`,
//!   `readme =` or `license-file =`, and Rust's `include_str!`,
//!   `include_bytes!`, `include!`, `#[path = ...]` and a template's
//!   `file = ...`; and a Rust string that is a path and nothing more,
//!   which a build script or a test reads from the crate's root
//!   (`"src/resolve.rs"`). It is resolved against its *base* -- the file's
//!   directory, or, for a Rust file's plain literal, the crate's root first
//!   (a test runs in it, and `CARGO_MANIFEST_DIR` is it) -- and taken only
//!   if what it names is in the tree, or in a directory the repository's
//!   `.gitignore` names at its root (`target/`): test data such as
//!   `../../etc/passwd` is left as it is. It is written again from the
//!   file's new place to its target's new place **through the same
//!   anchor** -- the directory it climbed to -- so that
//!   `../../crates/atomos-beta/data` stays a path through the root and
//!   `../data` one inside its crate: the inverse map gives back the very
//!   text.
//! - **Root-relative (rule P).** A token that holds a moved path at a
//!   component's beginning -- `crates/atomos-alpha/src/lib.rs`,
//!   `$REPO_ROOT/crates/atomos-alpha` -- has it replaced by where it went;
//!   so does one that climbs to nothing the tree holds but through a moved
//!   path, as a test lays a tree of its own the way the repository is laid
//!   (`../crates/atomos-alpha` in a manifest it writes), whose crates move
//!   with the repository's. Such a climb could as well be a path one `../`
//!   short, which no tree can tell from a test's own: the move says each
//!   ([`Climb`]: file, line, before and after) for a person to read.
//! - **A renamed crate's name**, `atomos-gamma` or `atomos_gamma`
//!   whole, has its new name.
//!
//! A **record** -- a decision, a measurement, the planning documents and
//! `QUESTIONS.md` -- keeps its words: what it says was true when it was
//! written, and a plain path a commit qualifies must still name what it
//! named then (`git archive <commit> crates/<crate>`, as measurement 0032 runs it).
//! Only its Markdown links are rewritten, since §8 requires them to resolve.

use super::map::Map;
use super::tree::Tree;

/// How a file's text is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Rust source.
    Rust,
    /// A Cargo manifest.
    Manifest,
    /// Markdown that is no record.
    Markdown,
    /// A record: only its links are rewritten.
    Record,
    /// Any other text.
    Other,
}

/// The records' places: what they say stays as it was written.
const RECORDS: [&str; 4] = [
    "docs/decisions/",
    "docs/measurements/",
    "docs/planning/",
    "docs/QUESTIONS.md",
];

/// Whether `path`'s file name ends in the extension `extension`, as Rust
/// and Cargo spell it: in lower case.
#[must_use]
pub fn extended(path: &str, extension: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|its| its == extension)
}

/// How the text of the file at `path` is read.
#[must_use]
pub fn form(path: &str) -> Form {
    if RECORDS.iter().any(|record| path.starts_with(record)) {
        Form::Record
    } else if extended(path, "rs") {
        Form::Rust
    } else if path == "Cargo.toml" || path.ends_with("/Cargo.toml") {
        Form::Manifest
    } else if extended(path, "md") {
        Form::Markdown
    } else {
        Form::Other
    }
}

/// Whether `byte` is one a path is written in.
fn in_path(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'/')
}

/// Cargo's environment variable that names a binary of the package a test
/// is built for (`CARGO_BIN_EXE_<name>`): a package's binary is named as
/// the package unless its manifest names it otherwise -- a name the move
/// renames too -- so the name after it is renamed with the package's.
const BINARY: &str = "CARGO_BIN_EXE_";

/// Whether `byte` is one a crate's name is written in.
fn in_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

/// The words before a quote that make the quoted text a path relative to
/// the file's directory, by form.
const QUOTED_RUST: [&str; 5] = [
    "include_str!(",
    "include_bytes!(",
    "include!(",
    "#[path =",
    "#[template(file =",
];
/// The same, in a manifest.
const QUOTED_MANIFEST: [&str; 4] = ["path =", "build =", "readme =", "license-file ="];

/// A climbing token that names nothing the tree holds, rewritten
/// root-relative by rule P because it holds a moved path: a test's own tree
/// laid as the repository is, or a path one `../` short. Which of the two no
/// tree can tell, so the move says each for a person to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Climb {
    /// The file, where it is before the move.
    pub path: String,
    /// The line of that file before the move, counted from 1.
    pub line: usize,
    /// The token as it was.
    pub before: String,
    /// The token as the move writes it.
    pub after: String,
}

impl std::fmt::Display for Climb {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}:{}: {} -> {}",
            self.path, self.line, self.before, self.after
        )
    }
}

/// Every [`Climb`] of `tree`'s texts the move's rules read, as `map`
/// moves them, in the order of their files.
#[must_use]
pub fn climbs(tree: &Tree, map: &Map) -> Vec<Climb> {
    let rewriter = Rewriter::new(map, tree);
    tree.iter()
        .filter(|(path, _)| super::rewritable(path))
        .filter_map(|(path, entry)| Some((path, entry.text()?)))
        .flat_map(|(path, text)| rewriter.climbs(text, path, &map.image(path)))
        .collect()
}

/// A text's paths and names rewritten by a map, as they are read in a tree.
#[derive(Debug)]
pub struct Rewriter<'a> {
    map: &'a Map,
    tree: &'a Tree,
    /// Every crate's root in the tree: each directory with a manifest.
    roots: Vec<String>,
    /// The directories the repository's `.gitignore` names at its root.
    ignored: Vec<String>,
}

impl<'a> Rewriter<'a> {
    /// The rewriter of `map`, its paths read in `tree`.
    #[must_use]
    pub fn new(map: &'a Map, tree: &'a Tree) -> Self {
        let roots = tree
            .paths()
            .filter_map(|path| path.strip_suffix("/Cargo.toml"))
            .map(str::to_owned)
            .collect();
        let ignored = tree
            .text(".gitignore")
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix('/')?.strip_suffix('/'))
            .filter(|name| !name.contains('/'))
            .map(str::to_owned)
            .collect();
        Self {
            map,
            tree,
            roots,
            ignored,
        }
    }

    /// The root of the crate `path` lies in: the deepest directory above
    /// it with a manifest.
    fn root_of(&self, path: &str) -> Option<&str> {
        self.roots
            .iter()
            .filter(|root| path.starts_with(root.as_str()) && path[root.len()..].starts_with('/'))
            .max_by_key(|root| root.len())
            .map(String::as_str)
    }

    /// `text`, the file at `before` that will be at `after`, rewritten.
    #[must_use]
    pub fn rewrite(&self, text: &str, before: &str, after: &str) -> String {
        self.rewritten(text, before, after).0
    }

    /// Each climbing token of `text`, the file at `before` that will be at
    /// `after`, that names nothing the tree holds and that rule P rewrites
    /// root-relative ([`Climb`]).
    #[must_use]
    pub fn climbs(&self, text: &str, before: &str, after: &str) -> Vec<Climb> {
        self.rewritten(text, before, after).1
    }

    /// `text` rewritten, and the climbs rule P rewrote in it.
    fn rewritten(&self, text: &str, before: &str, after: &str) -> (String, Vec<Climb>) {
        let form = form(before);
        let bytes = text.as_bytes();
        let mut written = String::with_capacity(text.len());
        let mut climbs = Vec::new();
        let mut copied = 0;
        let mut at = 0;
        let mut line = 0;
        let mut number = 1;
        while at < bytes.len() {
            if !in_path(bytes[at]) {
                if bytes[at] == b'\n' {
                    line = at + 1;
                    number += 1;
                }
                at += 1;
                continue;
            }
            let end = at
                + bytes[at..]
                    .iter()
                    .take_while(|byte| in_path(**byte))
                    .count();
            let next = bytes.get(end).copied();
            if let Some((new, climbed)) =
                self.token(&text[line..at], &text[at..end], next, form, before, after)
            {
                if climbed {
                    climbs.push(Climb {
                        path: before.to_owned(),
                        line: number,
                        before: text[at..end].to_owned(),
                        after: new.clone(),
                    });
                }
                written.push_str(&text[copied..at]);
                written.push_str(&new);
                copied = end;
            }
            at = end;
        }
        written.push_str(&text[copied..]);
        (written, climbs)
    }

    /// The token `token`, after `line` on its line, rewritten, or none
    /// where it stays; with it whether it is a climb that names nothing
    /// the tree holds, rewritten by rule P.
    fn token(
        &self,
        line: &str,
        token: &str,
        next: Option<u8>,
        form: Form,
        before: &str,
        after: &str,
    ) -> Option<(String, bool)> {
        // A sentence's full stop is no part of the path it ends.
        let core = token.trim_end_matches('.');
        let tail = &token[core.len()..];
        let linked = line.ends_with("](") || reference(line);
        let quoted = line.strip_suffix('"').is_some_and(|line| {
            let line = line.trim_end();
            match form {
                Form::Rust => QUOTED_RUST.iter().any(|word| line.ends_with(word)),
                Form::Manifest => QUOTED_MANIFEST.iter().any(|word| line.ends_with(word)),
                Form::Markdown | Form::Record | Form::Other => false,
            }
        });
        let climbs = core.starts_with("../")
            || core == ".."
            || (core.starts_with("/../") && line.ends_with(['"', '}', ')']));
        if form == Form::Record && !linked {
            return None;
        }
        // A Rust string that is a path and no more: a build script's or a
        // test's, read from the crate's root, where both run.
        let literal =
            form == Form::Rust && line.ends_with('"') && next == Some(b'"') && tail.is_empty();
        let bases = if linked || quoted || form != Form::Rust {
            Bases::Directory
        } else if climbs {
            Bases::RootThenDirectory
        } else {
            Bases::Root
        };
        if linked || quoted || climbs || literal {
            if let Some(new) = self.relative(core, bases, before, after) {
                return Some((format!("{new}{tail}"), false));
            }
            // A record keeps its words, and a climb that names what the
            // tree holds is as rule R left it.
            if form == Form::Record || (climbs && self.found(core, bases, before).is_some()) {
                return None;
            }
        }
        let moved = root_relative(self.map, core);
        if climbs {
            // A climb that names nothing is rewritten only where it holds
            // a moved path, and said, since what it meant no tree can tell.
            let moved = moved?;
            let new = self.renamed(&moved).unwrap_or(moved);
            return Some((format!("{new}{tail}"), true));
        }
        let renamed = self.renamed(moved.as_deref().unwrap_or(core));
        renamed.or(moved).map(|new| (format!("{new}{tail}"), false))
    }

    /// `core`, a path relative to a base, written from the file's new
    /// place; `file` where the base is the file's directory alone, and
    /// otherwise the crate's root first.
    fn relative(&self, core: &str, bases: Bases, before: &str, after: &str) -> Option<String> {
        let found = self.found(core, bases, before)?;
        let base_after = match found.base {
            Base::Root(root) => self.map.image(root).into_owned(),
            Base::Directory => parent(after).to_owned(),
        };
        let anchor_after = self.map.image(&found.anchor);
        let target_after = self.map.image(&found.target);
        let climbs_after = depth_below(&base_after, &anchor_after)?;
        let descent = below(&target_after, &anchor_after)?;
        let mut parts_after = vec![".."; climbs_after];
        parts_after.extend(descent.split('/').filter(|part| !part.is_empty()));
        let new = format!("{}{}{}", found.slash, parts_after.join("/"), found.trailing);
        (new != core).then_some(new)
    }

    /// What `core`, a path relative to a base in the file at `before`,
    /// names in the tree, read as [`Rewriter::relative`] reads it: none
    /// where it names nothing from any base.
    fn found<'c>(&'c self, core: &'c str, bases: Bases, before: &'c str) -> Option<Found<'c>> {
        let (slash, path) = match core.strip_prefix('/') {
            Some(path) => ("/", path),
            None => ("", core),
        };
        let (path, trailing) = match path.strip_suffix('/') {
            Some(path) => (path, "/"),
            None => (path, ""),
        };
        let parts: Vec<&str> = path.split('/').collect();
        let climbed = parts.iter().take_while(|part| **part == "..").count();
        let rest = &parts[climbed..];
        // A climb that names no directory is a path only joined to one --
        // `concat!(env!("CARGO_MANIFEST_DIR"), "/..")` -- and otherwise a
        // link's target or a prefix (`format!("../{unit}")`).
        if rest.iter().any(|part| matches!(*part, "" | "." | ".."))
            || (rest.is_empty() && slash.is_empty())
        {
            return None;
        }
        let mut read_from = Vec::new();
        if bases != Bases::Directory
            && let Some(root) = self.root_of(before)
        {
            read_from.push((Base::Root(root), root));
        }
        if bases != Bases::Root {
            read_from.push((Base::Directory, parent(before)));
        }
        read_from.into_iter().find_map(|(base, directory)| {
            let anchor = climb(directory, climbed)?;
            let target = join(&anchor, &rest.join("/"));
            let known = self.tree.exists(&target)
                || self.ignored.iter().any(|ignored| {
                    target == *ignored || target.starts_with(&format!("{ignored}/"))
                });
            known.then_some(Found {
                slash,
                trailing,
                base,
                anchor,
                target,
            })
        })
    }

    /// Whether the token `core` of the line `line` of the file at `path`,
    /// read as the move reads it, names what is in the tree, where it is a
    /// path that climbs: false for a dead link.
    #[must_use]
    pub fn names(&self, line: &str, core: &str, path: &str) -> bool {
        let rust = form(path) == Form::Rust;
        let linked = line.ends_with("](") || reference(line);
        let bases = if rust && !linked {
            Bases::RootThenDirectory
        } else {
            Bases::Directory
        };
        self.found(core, bases, path).is_some()
    }

    /// `token` with each renamed crate's name, whole, in its new name --
    /// as a package (`atomos-gamma`) or as a crate in Rust
    /// (`atomos_gamma`) -- or none where it holds none.
    fn renamed(&self, token: &str) -> Option<String> {
        let mut written = token.to_owned();
        for (before, after) in self.map.renames() {
            for (old, new) in [
                (before.to_owned(), after.to_owned()),
                (before.replace('-', "_"), after.replace('-', "_")),
            ] {
                written = whole(&written, &old, &new);
            }
        }
        (written != token).then_some(written)
    }
}

/// The directories a running machine lays out (the Filesystem Hierarchy
/// Standard's): a path below one names a file of a machine -- an installed
/// program's `/usr/lib/atomos/crates/<program>` -- and never one of the
/// repository, whatever its components say.
const MACHINE: &[&str] = &[
    "/usr/", "/etc/", "/var/", "/run/", "/opt/", "/lib/", "/boot/", "/sys/", "/proc/", "/dev/",
];

/// `core` with every moved path at one of its components' beginnings
/// replaced by where it went, or none where it holds none or is a
/// machine's path ([`MACHINE`]).
fn root_relative(map: &Map, core: &str) -> Option<String> {
    if MACHINE.iter().any(|directory| core.starts_with(directory)) {
        return None;
    }
    let mut written = String::new();
    let mut copied = 0;
    let mut at = 0;
    while at < core.len() {
        let rest = &core[at..];
        // A move is a whole path or a directory above it: it ends at a
        // component's end.
        if let Some((moved, to)) = map.moved(rest) {
            written.push_str(&core[copied..at]);
            written.push_str(to);
            copied = at + moved.len();
            at = copied;
            continue;
        }
        at = rest.find('/').map_or(core.len(), |slash| at + slash + 1);
    }
    (copied > 0).then(|| format!("{written}{}", &core[copied..]))
}

/// `text` with every path `map` moves, at a component's beginning,
/// replaced by where it went: what a program said about the tree before
/// the move, read after it.
#[must_use]
pub fn relocated(map: &Map, text: &str) -> String {
    let bytes = text.as_bytes();
    let mut written = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        let end = at
            + bytes[at..]
                .iter()
                .take_while(|byte| in_path(**byte))
                .count();
        if end == at {
            let width = text[at..].chars().next().map_or(1, char::len_utf8);
            written.push_str(&text[at..at + width]);
            at += width;
            continue;
        }
        let token = &text[at..end];
        let core = token.trim_end_matches('.');
        match root_relative(map, core) {
            Some(moved) => {
                written.push_str(&moved);
                written.push_str(&token[core.len()..]);
            }
            None => written.push_str(token),
        }
        at = end;
    }
    written
}

/// The numbers of the lines of `text` that name a path `map` moves, at a
/// component's beginning: what the move would rewrite there.
#[must_use]
pub fn mentions(map: &Map, text: &str) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            line.split(|character: char| !character.is_ascii() || !in_path(character as u8))
                .any(|token| root_relative(map, token.trim_end_matches('.')).is_some())
        })
        .map(|(number, _)| number + 1)
        .collect()
}

/// Where a relative path is read from, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bases {
    /// The file's directory.
    Directory,
    /// The crate's root, then the file's directory.
    RootThenDirectory,
    /// The crate's root alone.
    Root,
}

/// Which base a relative path was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base<'a> {
    /// The root of the crate the file is in.
    Root(&'a str),
    /// The file's own directory.
    Directory,
}

/// What a relative path names: how it was written around its parts, its
/// base, the directory it climbs to and what it names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found<'a> {
    slash: &'static str,
    trailing: &'static str,
    base: Base<'a>,
    anchor: String,
    target: String,
}

/// The directory `path` is in, the root being the empty path.
fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// `text` with each of `map`'s renamed crates, whole, back in the name it
/// is renamed from: what a program says of the tree after the move, read
/// as of the tree before.
#[must_use]
pub fn renamed_back(map: &Map, text: &str) -> String {
    let mut written = text.to_owned();
    for (after, before) in map.renames() {
        written = whole(&written, after, before);
        written = whole(
            &written,
            &after.replace('-', "_"),
            &before.replace('-', "_"),
        );
    }
    written
}

/// Whether `line` is a Markdown reference definition up to its target:
/// `[label]: `.
fn reference(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with('[')
        && line
            .trim_end()
            .strip_suffix(':')
            .is_some_and(|label| label.ends_with(']') && line.ends_with(' '))
}

/// `text` with every whole `old` -- neither letter, digit, `_` nor `-`
/// either side -- as `new`.
fn whole(text: &str, old: &str, new: &str) -> String {
    let bytes = text.as_bytes();
    let mut written = String::with_capacity(text.len());
    let mut copied = 0;
    for (at, _) in text.match_indices(old) {
        let end = at + old.len();
        let alone = (at == 0 || !in_name(bytes[at - 1]) || text[..at].ends_with(BINARY))
            && (end == bytes.len() || !in_name(bytes[end]));
        if alone && at >= copied {
            written.push_str(&text[copied..at]);
            written.push_str(new);
            copied = end;
        }
    }
    written.push_str(&text[copied..]);
    written
}

/// The directory `count` levels above `base`, the root being the empty
/// path; none above the root.
fn climb(base: &str, count: usize) -> Option<String> {
    let mut parts: Vec<&str> = base.split('/').filter(|part| !part.is_empty()).collect();
    parts.len().checked_sub(count).map(|keep| {
        parts.truncate(keep);
        parts.join("/")
    })
}

/// `path` below `directory`, the root being the empty path.
fn join(directory: &str, path: &str) -> String {
    match (directory.is_empty(), path.is_empty()) {
        (true, _) => path.to_owned(),
        (false, true) => directory.to_owned(),
        (false, false) => format!("{directory}/{path}"),
    }
}

/// How many levels `path` lies below `directory`, where it is at or below.
fn depth_below(path: &str, directory: &str) -> Option<usize> {
    below(path, directory).map(|rest| rest.split('/').filter(|part| !part.is_empty()).count())
}

/// What of `path` lies below `directory`, where it is at or below it.
fn below<'b>(path: &'b str, directory: &str) -> Option<&'b str> {
    if directory.is_empty() {
        return Some(path);
    }
    let rest = path.strip_prefix(directory)?;
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix('/')
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Form, Rewriter, below, climb, form, join, mentions, relocated, whole};
    use crate::restructure::map::Map;
    use crate::restructure::tree::{Entry, Tree};

    fn pairs(list: &[(&str, &str)]) -> BTreeMap<String, String> {
        list.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    /// A tree of the paths named, each with its own path as its text.
    fn tree(paths: &[&str]) -> Tree {
        paths
            .iter()
            .map(|path| ((*path).to_owned(), Entry::file(path.as_bytes())))
            .collect()
    }

    fn map() -> Map {
        Map::new(
            pairs(&[
                ("crates/atomos-alpha", "crates/build/atomos-alpha"),
                ("crates/atomos-beta", "crates/build/atomos-beta"),
                (
                    "crates/atomos-gamma",
                    "crates/desktop/session/desk/atomos-desk-gamma",
                ),
                ("tools/targets", "tools/fuzz_targets"),
            ]),
            pairs(&[("atomos-gamma", "atomos-desk-gamma")]),
        )
    }

    fn before() -> Tree {
        let mut tree = tree(&[
            "Cargo.toml",
            "Cargo.lock",
            "docs/x.md",
            "docs/decisions/0001-x.md",
            "crates/atomos-alpha/Cargo.toml",
            "crates/atomos-alpha/src/lib.rs",
            "crates/atomos-alpha/src/a/b.rs",
            "crates/atomos-alpha/data/x",
            "crates/atomos-alpha/tests/fixtures/f",
            "crates/atomos-beta/Cargo.toml",
            "crates/atomos-beta/data/feeds/x",
            "crates/atomos-gamma/Cargo.toml",
            "crates/atomos-gamma/src/lib.rs",
            "tools/Cargo.toml",
            "tools/targets/read_x.rs",
        ]);
        tree.insert(".gitignore", Entry::file("/target/\n**/*.bk\n/out/x/\n"));
        tree
    }

    /// `text` of the file at `path`, rewritten by the map and back.
    fn there_and_back(text: &str, path: &str) -> String {
        let map = map();
        let before = before();
        let after_path = map.image(path).into_owned();
        let forth = Rewriter::new(&map, &before).rewrite(text, path, &after_path);
        let after: Tree = before
            .iter()
            .map(|(path, entry)| (map.image(path).into_owned(), entry.clone()))
            .collect();
        let back = map.inverse();
        let returned = Rewriter::new(&back, &after).rewrite(&forth, &after_path, path);
        assert_eq!(
            returned, text,
            "{path}: {text:?} became {forth:?} and back {returned:?}"
        );
        forth
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// A climb that names nothing the tree holds and is rewritten
    /// root-relative is said with its file, its line, and the token before
    /// and after; one that resolves, one that stays, a record's and a plain
    /// root-relative path are not.
    #[test]
    fn a_climb_that_names_nothing_and_is_rewritten_is_said() {
        let mut tree = before();
        let lib = "crates/atomos-alpha/src/lib.rs";
        let text = "// one short\n\
                    const A: &str = \"../crates/atomos-beta/data/feeds\";\n\
                    const B: &str = \"../../crates/atomos-beta/data/feeds\";\n\
                    const C: &str = \"../../etc/passwd\";\n\
                    const D: &str = \"crates/atomos-beta\";\n\
                    const E: &str = \"../crates/atomos-gamma/gone\"; // \"../crates/atomos-beta/x.\"\n\
                    const F: &str = \"../tests/fixtures/crates/atomos-beta/x\";\n\
                    const G: &str = \"../x/atomos-gamma\";\n";
        tree.insert(lib, Entry::file(text));
        tree.insert(
            "crates/atomos-alpha/tests/fixtures/crates/atomos-beta/x",
            Entry::file(""),
        );
        tree.insert(
            "docs/decisions/0001-x.md",
            Entry::file("[a](../crates/atomos-beta/gone)\n"),
        );
        let said: Vec<String> = super::climbs(&tree, &map())
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "crates/atomos-alpha/src/lib.rs:2: ../crates/atomos-beta/data/feeds -> ../crates/build/atomos-beta/data/feeds",
                "crates/atomos-alpha/src/lib.rs:6: ../crates/atomos-gamma/gone -> ../crates/desktop/session/desk/atomos-desk-gamma/gone",
                "crates/atomos-alpha/src/lib.rs:6: ../crates/atomos-beta/x. -> ../crates/build/atomos-beta/x.",
            ]
        );
        // The move that writes them writes them as said; a climb that
        // names what the tree holds, and moves with it, and one that names
        // nothing and holds a renamed crate's name alone, stay as written.
        let moved =
            Rewriter::new(&map(), &tree).rewrite(text, lib, "crates/build/atomos-alpha/src/lib.rs");
        for kept in [
            "\"../tests/fixtures/crates/atomos-beta/x\"",
            "\"../x/atomos-gamma\"",
        ] {
            assert!(moved.contains(kept), "{kept}: {moved}");
        }
        assert!(
            moved.contains("\"../crates/build/atomos-beta/data/feeds\""),
            "{moved}"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_relative_path_keeps_the_anchor_it_climbs_to() {
        let lib = "crates/atomos-alpha/src/lib.rs";
        assert_eq!(
            there_and_back("include_str!(\"../data/x\")", lib),
            "include_str!(\"../data/x\")"
        );
        assert_eq!(
            there_and_back(
                "concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../Cargo.lock\")",
                lib
            ),
            "concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../../Cargo.lock\")"
        );
        assert_eq!(
            there_and_back("join(\"../atomos-beta/data/feeds\")", lib),
            "join(\"../../build/atomos-beta/data/feeds\")"
        );
        assert_eq!(
            there_and_back("join(\"../../crates/atomos-beta/data\")", lib),
            "join(\"../../../crates/build/atomos-beta/data\")"
        );
        assert_eq!(
            there_and_back("format!(\"{}/../../target/release\", root)", lib),
            "format!(\"{}/../../../target/release\", root)"
        );
        assert_eq!(there_and_back("\"/../..\"", lib), "\"/../../..\"");
        assert_eq!(there_and_back("\"../../docs/\"", lib), "\"../../../docs/\"");
        // What climbs to nothing the tree holds, through a moved crate's
        // folder -- a test's own tree, laid as the repository is -- moves as
        // the root-relative path it holds.
        assert_eq!(
            there_and_back("\"../crates/atomos-beta\"", lib),
            "\"../crates/build/atomos-beta\""
        );
        // Test data, and what climbs above the root, stays.
        for kept in [
            "\"../../etc/passwd\"",
            "\"../../../../../x\"",
            "\"../a/./b\"",
            "\"../\"",
            "format!(\"../{unit}\")",
            "\"../..\"",
            "a/../../docs",
        ] {
            assert_eq!(there_and_back(kept, lib), kept);
        }
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_rust_file_s_plain_literal_is_read_from_its_crate_s_root_then_its_directory() {
        let deep = "crates/atomos-alpha/src/a/b.rs";
        // From the crate's root, as a test reads it.
        assert_eq!(
            there_and_back("\"../../docs/x.md\"", deep),
            "\"../../../docs/x.md\""
        );
        // From the file's directory, where the root names nothing.
        assert_eq!(
            there_and_back("\"../../tests/fixtures/f\"", deep),
            "\"../../tests/fixtures/f\""
        );
        // An include is the file's own.
        assert_eq!(
            there_and_back("include_bytes!(\"../../data/x\")", deep),
            "include_bytes!(\"../../data/x\")"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_context_makes_a_path_that_does_not_climb_relative() {
        assert_eq!(
            there_and_back(
                "[dependencies]\nx = { path = \"crates/atomos-beta\" }\n",
                "Cargo.toml"
            ),
            "[dependencies]\nx = { path = \"crates/build/atomos-beta\" }\n"
        );
        assert_eq!(
            there_and_back(
                "[[bin]]\npath = \"targets/read_x.rs\"\n",
                "tools/Cargo.toml"
            ),
            "[[bin]]\npath = \"fuzz_targets/read_x.rs\"\n"
        );
        assert_eq!(
            there_and_back(
                "x = { path = \"../crates/atomos-beta\" }",
                "tools/Cargo.toml"
            ),
            "x = { path = \"../crates/build/atomos-beta\" }"
        );
        assert_eq!(
            there_and_back("See [it](../crates/atomos-alpha/data/x#L3).", "docs/x.md"),
            "See [it](../crates/build/atomos-alpha/data/x#L3)."
        );
        assert_eq!(
            there_and_back("[it]: ../crates/atomos-beta\n", "docs/x.md"),
            "[it]: ../crates/build/atomos-beta\n"
        );
        // A context naming nothing of the tree leaves the token to rule P.
        assert_eq!(
            there_and_back("x = { path = \"nowhere\" }", "Cargo.toml"),
            "x = { path = \"nowhere\" }"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    /// A path from the repository's root, and a renamed crate's name, are
    /// rewritten whole wherever a token holds them -- but in a path on a
    /// running machine, which names no file of the repository.
    #[test]
    fn a_root_relative_path_and_a_renamed_crate_are_rewritten_whole() {
        let script = "ci/legacy.sh";
        assert_eq!(
            there_and_back("cd \"$REPO_ROOT/crates/atomos-alpha/src\"", script),
            "cd \"$REPO_ROOT/crates/build/atomos-alpha/src\""
        );
        assert_eq!(
            there_and_back(
                "crates/atomos-alpha. crates/atomos-alphabet crates/atomos-beta:12",
                script
            ),
            "crates/build/atomos-alpha. crates/atomos-alphabet crates/build/atomos-beta:12"
        );
        assert_eq!(
            there_and_back("ls tools/targets/*.rs", script),
            "ls tools/fuzz_targets/*.rs"
        );
        // A machine's path is no repository's, though a component of it
        // says a moved crate; a checkout's is.
        let installed = "Path::new(\"/usr/lib/atomos/crates/atomos-alpha\")";
        assert_eq!(
            there_and_back(installed, "crates/atomos-alpha/src/lib.rs"),
            installed
        );
        assert_eq!(
            there_and_back("/home/someone/atomos/crates/atomos-alpha", script),
            "/home/someone/atomos/crates/build/atomos-alpha"
        );
        assert_eq!(
            there_and_back(
                "use atomos_gamma::seat; -p atomos-gamma atomos-gamma-protocols x_atomos_gamma",
                script
            ),
            "use atomos_desk_gamma::seat; -p atomos-desk-gamma atomos-gamma-protocols x_atomos_gamma"
        );
        // A binary named as its package, by Cargo's variable for it.
        assert_eq!(
            there_and_back(
                "env!(\"CARGO_BIN_EXE_atomos-gamma\") X_EXE_atomos-gamma",
                "crates/atomos-gamma/tests/program.rs"
            ),
            "env!(\"CARGO_BIN_EXE_atomos-desk-gamma\") X_EXE_atomos-gamma"
        );
        assert_eq!(
            there_and_back("crates/atomos-gamma/src/lib.rs", script),
            "crates/desktop/session/desk/atomos-desk-gamma/src/lib.rs"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_keeps_its_words_and_has_its_links_rewritten() {
        let record = "docs/decisions/0001-x.md";
        assert_eq!(
            there_and_back(
                "`git archive c4e480f crates/atomos-alpha` by atomos-gamma, [the engine](../../crates/atomos-alpha/data/x)",
                record
            ),
            "`git archive c4e480f crates/atomos-alpha` by atomos-gamma, [the engine](../../crates/build/atomos-alpha/data/x)"
        );
        // A link that named nothing when the record was written keeps its
        // words too: there is no file for it to follow.
        assert_eq!(
            there_and_back("[gone](../../crates/atomos-alpha/gone.md)", record),
            "[gone](../../crates/atomos-alpha/gone.md)"
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_naming_a_moved_path_is_found() {
        let text = "a\nsee crates/atomos-alpha.\nb crates/atomos-alphabet\n../../crates/atomos-beta/x \u{e9}\n";
        assert_eq!(mentions(&map(), text), [2, 4]);
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: relation.
    #[test]
    fn a_program_s_words_are_read_back_through_the_map() {
        assert_eq!(
            relocated(
                &map().inverse(),
                "crates/build/atomos-alpha/src/lib.rs - f (line 3) \u{e9} crates/build/atomos-alpha."
            ),
            "crates/atomos-alpha/src/lib.rs - f (line 3) \u{e9} crates/atomos-alpha."
        );
    }

    /// Verifies: REQ-CI-597. Technique: partition. Oracle: specification.
    #[test]
    fn each_file_is_read_in_its_form() {
        assert_eq!(form("docs/QUESTIONS.md"), Form::Record);
        assert_eq!(form("docs/planning/roadmap.md"), Form::Record);
        assert_eq!(form("crates/a/src/lib.rs"), Form::Rust);
        assert_eq!(form("Cargo.toml"), Form::Manifest);
        assert_eq!(form("crates/a/Cargo.toml"), Form::Manifest);
        assert_eq!(form("docs/x.md"), Form::Markdown);
        assert_eq!(form("ci/x.sh"), Form::Other);
    }

    /// Verifies: REQ-CI-597. Technique: boundary. Oracle: specification.
    #[test]
    fn the_path_helpers_say_what_they_name() {
        assert_eq!(climb("a/b/c", 2).as_deref(), Some("a"));
        assert_eq!(climb("a", 1).as_deref(), Some(""));
        assert_eq!(climb("a", 2), None);
        assert_eq!(join("", "x"), "x");
        assert_eq!(join("a", ""), "a");
        assert_eq!(join("a", "x"), "a/x");
        assert_eq!(below("a/b", ""), Some("a/b"));
        assert_eq!(below("a/b", "a"), Some("b"));
        assert_eq!(below("a", "a"), Some(""));
        assert_eq!(below("ab", "a"), None);
        assert_eq!(below("b", "a"), None);
        assert_eq!(whole("a-b a-bc x-a-b a-b", "a-b", "c"), "c a-bc x-a-b c");
    }

    /// Verifies: REQ-CI-597. Technique: boundary. Oracle: specification.
    #[test]
    fn a_path_whose_anchor_the_file_leaves_is_left_alone() {
        // The file moves out of the directory its link is anchored in.
        let map = Map::new(
            pairs(&[("a/b", "x/b"), ("a/c.md", "y/c.md")]),
            BTreeMap::new(),
        );
        let tree = tree(&["a/b/d", "a/c.md"]);
        let rewriter = Rewriter::new(&map, &tree);
        assert_eq!(rewriter.rewrite("[d](b/d)", "a/c.md", "y/c.md"), "[d](b/d)");
        assert_eq!(
            rewriter.rewrite("\"./b/d\"", "a/c.md", "y/c.md"),
            "\"./b/d\""
        );
    }
}
