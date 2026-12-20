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

use atomos_epoch::{START, hash};

/// The crates whose source can change what any module produces.
///
/// Relative to this crate. Over-inclusion costs a rebuild; under-inclusion
/// costs a wrong image, so anything a module can see is in here: every
/// atomos crate this one depends on, which a test holds this list to.
const FOUNDATION: &[&str] = &[
    "../atomos-modulekit/src",
    "../atomos-config/src",
    "../atomos-oci/src",
    // Renders the ruleset and NetworkManager's settings: a change to how a
    // template is filled is a change to what those modules write.
    "../atomos-template/src",
    // Writes the response policy zones the resolver reads, and the settings
    // the threat feeds' fetcher reads (decision 0089).
    "../atomos-feeds/src",
    // The XDP program's sources and the names its unit is written with
    // (decision 0086); the sources themselves are in the step it writes.
    "../atomos-ingress/src",
    // Writes the two tars of every package the modules build themselves
    // (src/deb.rs, decision 0135): its writer decides their bytes.
    "../atomos-archive/src",
    // The escrow's recipients as the keyring reads them, and the sealing's
    // interval (src/journal.rs), and the rights an administrator's key is
    // written with (src/ssh.rs).
    "../atomos-vault/src",
    // The digests a module writes down: a package's in its index, the XDP
    // program's and the zfs module's.
    "../atomos-cryptography/src",
    // How an error is said: nothing a step writes today, and in here all
    // the same, as every crate this one depends on is (tests/caching.rs).
    "../atomos-journal/src",
    // The values a module takes, as the configuration's reader hands them
    // over with where each was written (decision 0126).
    "../atomos-yaml/src",
    // The journal shipper's settings, written by the telemetry module as the
    // shipper reads them (roadmap M7.5).
    "../atomos-node/src",
    // Where the wake broker's socket and program are, which the desktop's
    // units name (decision 0138).
    "../atomos-wake/src",
];

fn main() {
    let modules = Path::new("src");
    println!("cargo:rerun-if-changed=src");
    for root in FOUNDATION {
        println!("cargo:rerun-if-changed={root}");
    }

    let sources = atomos_epoch::rust_files(modules).unwrap_or_else(|error| unreadable(&error));
    let foundation = atomos_epoch::of(env!("CARGO_PKG_VERSION"), FOUNDATION)
        .unwrap_or_else(|error| unreadable(&error));

    // What each module's own source hashes to, and which other modules it
    // reaches. `crate::x`, alone or in a `use crate::{x, y}` group, is how one
    // module names another in this crate; a name that is not a module here
    // simply matches nothing.
    let mut own: BTreeMap<String, u64> = BTreeMap::new();
    let mut reaches: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut identifiers: BTreeMap<String, String> = BTreeMap::new();

    // A file is its module's: `src/x.rs`, and every file of `src/x/` --
    // `mod.rs` and the submodules beside it (§5d rule 9) -- is the module
    // `x`, its files hashed in their sorted order, what each reaches joined.
    for file in &sources {
        let Some(stem) = file
            .strip_prefix(modules)
            .ok()
            .and_then(|relative| relative.components().next())
            .and_then(|first| first.as_os_str().to_str())
            .map(|first| first.trim_end_matches(".rs"))
        else {
            continue;
        };
        let bytes = atomos_epoch::read(file).unwrap_or_else(|error| unreadable(&error));
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let seed = own.get(stem).copied().unwrap_or(START);
        own.insert(stem.to_owned(), hash(text.as_bytes(), seed));
        reaches
            .entry(stem.to_owned())
            .or_default()
            .extend(reached_in(&text));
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

/// Stop the build over a source this script cannot read (§13): read as
/// nothing, it would keep its number while its contents changed, and every
/// result of the modules that reach it would be served from before the
/// change.
fn unreadable(error: &atomos_epoch::Error) -> ! {
    panic!(
        "{}: {}. The modules' cache epochs are computed from their source, and one that \
         cannot be read is one whose changes would not reach the cache (§13)",
        error.path.display(),
        error.source
    )
}

// The modules a source reaches, by the text of it: shared with the crate's
// tests, which is where the rules for reading it are pinned.
include!("src/reach.rs");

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
