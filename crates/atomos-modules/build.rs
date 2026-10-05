// SPDX-License-Identifier: Apache-2.0

//! What invalidates a module's cached results, worked out rather than typed.
//!
//! §13 says a behavioural change to a module must not be served from the
//! cache. That used to be a number in each module, raised by hand — and a
//! number raised by hand is a number somebody forgets at eleven at night, with
//! a failure that is silent and looks like the code not working. It happened:
//! `apt` gained one line of environment, every module that installs a package
//! produced a different image, and every one of their keys was unchanged.
//!
//! So the number is computed here, at compile time, from the two things that
//! can change what a step produces:
//!
//! 1. **The source this module can reach** — its own file, and every module in
//!    this crate it calls, transitively. A module that calls `crate::apt` is
//!    invalidated by a change to `apt.rs` whether or not anybody noticed.
//! 2. **The foundation underneath all of them** — the crates this one depends
//!    on. A change to how the image tree accepts a write, or to how the schema
//!    becomes a step, changes results in every module at once.
//!
//! Plus the package version, so that a release never serves a cache from
//! another release: that is the only case an operator can be in, since they
//! never change a source file.
//!
//! **No semantics.** This does not know what a change means, and does not try:
//! moving a comment invalidates a module's results. Rebuilding is seconds and
//! a stale layer is a wrong image, so the trade is not close.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The crates whose source can change what any module produces.
///
/// Relative to this crate. Over-inclusion costs a rebuild; under-inclusion
/// costs a wrong image, so anything a module can see is in here.
const FOUNDATION: &[&str] = &[
    "../atomos-modulekit/src",
    "../atomos-config/src",
    "../atomos-oci/src",
    // Renders the ruleset and NetworkManager's settings: a change to how a
    // template is filled is a change to what those modules write.
    "../atomos-template/src",
];

fn main() {
    let modules = Path::new("src");
    println!("cargo:rerun-if-changed=src");
    for root in FOUNDATION {
        println!("cargo:rerun-if-changed={root}");
    }

    let sources = rust_files(modules);
    let foundation = FOUNDATION
        .iter()
        .flat_map(|root| rust_files(Path::new(root)))
        .fold(
            hash(env!("CARGO_PKG_VERSION").as_bytes(), START),
            |carried, file| hash(&read(&file), carried),
        );

    // What each module's own source hashes to, and which other modules it
    // reaches. `crate::x`, alone or in a `use crate::{x, y}` group, is how one
    // module names another in this crate; a name that is not a module here
    // simply matches nothing.
    let mut own: BTreeMap<String, u64> = BTreeMap::new();
    let mut reaches: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut identifiers: BTreeMap<String, String> = BTreeMap::new();

    for file in &sources {
        let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        let text = String::from_utf8_lossy(&read(file)).into_owned();
        own.insert(stem.to_owned(), hash(text.as_bytes(), START));
        reaches.insert(stem.to_owned(), reached_in(&text));
        if let Some(id) = declared_id(&text) {
            identifiers.insert(stem.to_owned(), id);
        }
    }

    let mut arms = String::new();
    let mut installing = Vec::new();
    for (stem, id) in &identifiers {
        let mut carried = foundation;
        let reached_by_it = closure(stem, &reaches);
        // Whether its steps can install packages: whether it reaches the one
        // module that does (§5a). Reaching it for anything at all counts — a
        // module that installs only sometimes is one that installs, which is
        // the safe direction (Q-082).
        if reached_by_it.contains(PACKAGE_MODULE) {
            installing.push(format!("{id:?}"));
        }
        // In the generated file, because the first question about a number
        // like this is always "what went into it".
        let _ = writeln!(
            arms,
            "        // {id}: {}",
            reached_by_it.iter().cloned().collect::<Vec<_>>().join(", ")
        );
        for reached in reached_by_it {
            carried = hash(
                reached.as_bytes(),
                hash(
                    &own.get(&reached).copied().unwrap_or_default().to_le_bytes(),
                    carried,
                ),
            );
        }
        // And the module's own name last. Two modules that call each other
        // have one closure and would otherwise have one number -- which is not
        // wrong, since a change to either invalidates both, but a table with
        // two identical rows reads like a mistake.
        carried = hash(id.as_bytes(), carried);

        // With separators, because the generated file is linted like any
        // other: a number this long without them is one clippy refuses.
        let _ = writeln!(arms, "        {id:?} => {},", separated(carried));
    }

    let generated = format!(
        "/// What invalidates a module's cached results (§13).\n\
         ///\n\
         /// Generated by `build.rs` from the module's own source, everything in\n\
         /// this crate it reaches, the crates underneath and the package version.\n\
         /// A module that is not in the table gets the foundation's own number,\n\
         /// which is still a number that changes when anything under it does.\n\
         pub(crate) fn of(module: &str) -> u64 {{\n\
         \x20   match module {{\n{arms}        _ => {},\n    }}\n}}\n\
         \n\
         /// Whether a module's steps can install packages (Q-082): whether it\n\
         /// reaches the package module, worked out here from the same graph as\n\
         /// the epochs. A module that is not in the table is taken to install:\n\
         /// not knowing is not a reason to skip the question.\n\
         pub(crate) fn installs(module: &str) -> bool {{\n\
         \x20   !matches!(module, {not_installing})\n}}\n",
        separated(foundation),
        not_installing = not_installing(&identifiers, &installing),
    );
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    std::fs::write(out.join("epochs.rs"), generated).expect("a writable output directory");
}

/// Every `.rs` file under a directory, in a fixed order.
///
/// Sorted, because a hash that depended on the order a directory happened to
/// be read in would differ between machines — which is exactly what §13 is
/// about.
fn rust_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut left = vec![root.to_path_buf()];
    while let Some(directory) = left.pop() {
        let entries =
            std::fs::read_dir(&directory).unwrap_or_else(|error| unreadable(&directory, &error));
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                left.push(path);
            } else if path.extension().is_some_and(|kind| kind == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// A file's bytes.
///
/// One that cannot be read stops the build (§13): read as nothing, it would
/// keep its number while its contents changed, and every result of the
/// modules that reach it would be served from before the change.
fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|error| unreadable(path, &error))
}

/// Stop the build over a source this script cannot read.
fn unreadable(path: &Path, error: &std::io::Error) -> ! {
    panic!(
        "{}: {error}. The modules' cache epochs are computed from their source, and one that \
         cannot be read is one whose changes would not reach the cache (§13)",
        path.display()
    )
}

/// The modules a source file names **in its code**.
///
/// Comments are cut off first, and that is not a nicety: a doc comment in
/// `apt.rs` that links to `crate::firewall` would otherwise be an edge from
/// apt to the firewall, and with the firewall's real edge back to apt the two
/// would be one cycle — which collapsed six modules onto one number the first
/// time this ran. Cross-references between documents are not calls.
fn reached_in(text: &str) -> BTreeSet<String> {
    let code: String = text
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let mut named = named_in(&code);
    named.retain(|name| !only_by_its_identifier(&code, name));
    named
}

/// Whether a module names another only by the identifier it answers to --
/// `apt::ID`, in its `after` list. That orders it after the other; it runs
/// none of the other's code, and counting it as reached made every module
/// ordered after the package module one that installs packages. Any other
/// path through the name -- a function, a type, a group -- still counts, which
/// keeps the working-out on the side of counting too much (Q-082).
fn only_by_its_identifier(code: &str, name: &str) -> bool {
    let path = format!("{name}::");
    let mut found = false;
    for (at, _) in code.match_indices(&path) {
        let longer = code[..at]
            .chars()
            .next_back()
            .is_some_and(|before| before.is_ascii_alphanumeric() || before == '_');
        if longer {
            continue;
        }
        if leading_name(&code[at + path.len()..]) != "ID" {
            return false;
        }
        found = true;
    }
    found
}

/// The modules a source names through `crate::`.
fn named_in(code: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = code;
    while let Some(at) = rest.find("crate::") {
        rest = &rest[at + "crate::".len()..];
        // `crate::{a, b::{self, C}}` names `a` and `b`: one name for each
        // item of the group, at its own level.
        let items = match rest.strip_prefix('{') {
            Some(group) => top_level(group),
            None => vec![rest],
        };
        found.extend(
            items
                .into_iter()
                .map(leading_name)
                .filter(|name| !name.is_empty()),
        );
    }
    found
}

/// The items of a `{…}` group, up to the brace that closes it: split at the
/// commas that are not inside a nested group.
fn top_level(group: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let (mut depth, mut start) = (0usize, 0);
    for (at, character) in group.char_indices() {
        match character {
            '{' => depth += 1,
            '}' if depth == 0 => {
                items.push(&group[start..at]);
                return items;
            }
            '}' => depth -= 1,
            ',' if depth == 0 => {
                items.push(&group[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    items.push(&group[start..]);
    items
}

/// The name a path starts with.
fn leading_name(path: &str) -> String {
    path.trim_start()
        .chars()
        .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
        .collect()
}

/// A module and everything it reaches, transitively.
fn closure(start: &str, reaches: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut left = vec![start.to_owned()];
    while let Some(name) = left.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(further) = reaches.get(&name) {
            left.extend(further.iter().cloned());
        }
    }
    seen
}

/// The module every other one installs packages through (§5a), by its file.
const PACKAGE_MODULE: &str = "apt";

/// The modules that do **not** install, as a match pattern.
///
/// Written as the exception rather than the rule, so that a module the table
/// does not know falls on the side of asking the archive.
fn not_installing(identifiers: &BTreeMap<String, String>, installing: &[String]) -> String {
    let others: Vec<String> = identifiers
        .values()
        .map(|id| format!("{id:?}"))
        .filter(|id| !installing.contains(id))
        .collect();
    if others.is_empty() {
        // A pattern that matches nothing, so that every module installs.
        "\"\" if false".to_owned()
    } else {
        others.join(" | ")
    }
}

/// The `ID` a module declares, which is the name the cache key uses.
fn declared_id(text: &str) -> Option<String> {
    let at = text.find("pub const ID: &str = \"")?;
    let rest = &text[at + 22..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

/// A number as Rust wants it written: grouped in threes.
fn separated(value: u64) -> String {
    let digits: Vec<char> = value.to_string().chars().collect();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.iter().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push('_');
        }
        out.push(*digit);
    }
    out
}

/// Where the hash starts. FNV-1a's offset basis.
const START: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a over some bytes, continuing from what came before.
///
/// Written here rather than taken from a crate because a build script with a
/// dependency is a second dependency graph, and what this needs is a number
/// that changes when the bytes change — not a cryptographic one. The result
/// goes into a SHA-256 cache key, which is where the strength is.
fn hash(bytes: &[u8], mut carried: u64) -> u64 {
    for byte in bytes {
        carried ^= u64::from(*byte);
        carried = carried.wrapping_mul(0x0000_0100_0000_01b3);
    }
    carried
}
