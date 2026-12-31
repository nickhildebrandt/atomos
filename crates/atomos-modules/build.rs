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
//! So the number is worked out here, at compile time, by `atomos-epoch` --
//! as the engine's are (decision 0159) -- from what can change what a step
//! produces:
//!
//! 1. **The source this module can reach** — its own files, and every module
//!    of this crate its code goes through, transitively, or that completes a
//!    type of one with an `impl`. A module that calls `crate::apt` is
//!    invalidated by a change to `apt.rs` whether or not anybody noticed.
//! 2. **The crates beneath it** -- every crate its reach names, and every
//!    crate those link, directly or through another, worked out from the
//!    lock and the manifests rather than listed: of a crate the workspace
//!    builds from a path, every file its library compiles -- the library's
//!    module tree from its root, never its program's `src/main.rs` or a
//!    module only that declares, its `data/`, its manifest and build
//!    script, and what its source includes from elsewhere in the
//!    repository, as atomos-config's desktop schema reads the manual's
//!    `SUMMARY.md`; of a crate from a registry, its version and checksum as
//!    the lock pins it; this crate's own manifest, build script and `data/`;
//!    the workspace's manifest as far as it can change what is compiled;
//!    and the toolchain the workspace pins. A change to how the
//!    image tree accepts a write, how the schema becomes a step, a table the
//!    configuration compiles in or a linked crate's new version changes the
//!    results of every module whose code reaches it; a version bumped of a
//!    crate none of them reaches changes none.
//!
//! Plus the package version, so that a release never serves a cache from
//! another release: that is the only case an operator can be in, since they
//! never change a source file.
//!
//! **No semantics.** This does not know what a change means, and does not try:
//! moving a comment invalidates a module's results. Rebuilding a step is
//! seconds and a stale layer is a wrong image, so the trade is not close.
//! Rebuilding a compile is not seconds: OpenZFS's kernel module, which the
//! `zfs` module's epoch keys until it is a recipe of the base line
//! (02-kernelsign, decision 0300), took 187.8 s once a comment in the
//! systemd module had moved that epoch (effectpool, 2026-12-23). The base
//! line's recipes are keyed by what their build reads, never by an epoch of
//! this crate (`atomos_recipe::key`).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

fn main() {
    let mut epochs = atomos_epoch::Epochs::read(
        atomos_epoch::workspace_directory(),
        (Path::new(""), env!("CARGO_PKG_NAME")),
        env!("CARGO_PKG_VERSION"),
        Some("ID"),
    )
    .unwrap_or_else(|error| atomos_epoch::stop(&error, "The modules' cache epochs"));

    // The `ID` each module declares, which is the name the cache key uses,
    // by the module whose files declare it.
    let mut identifiers: BTreeMap<String, String> = BTreeMap::new();
    for (module, files) in epochs.this().modules() {
        for file in &files.files {
            let text =
                String::from_utf8_lossy(&atomos_epoch::read(file).unwrap_or_else(|error| {
                    atomos_epoch::stop(&error, "The modules' cache epochs")
                }))
                .into_owned();
            if let Some(id) = declared_id(&text) {
                identifiers.insert(module.clone(), id);
            }
        }
    }

    let mut arms = String::new();
    let mut parted = String::new();
    let mut parts = Parts::default();
    let mut installing = Vec::new();
    let mut made_of = String::new();
    for (module, id) in &identifiers {
        let derived = epochs
            .of(&[module])
            .unwrap_or_else(|error| atomos_epoch::stop(&error, "The modules' cache epochs"));
        let _ = writeln!(parted, "        {id:?} => {},", parts.listed(&derived));
        // Whether its steps can install packages: whether it reaches the one
        // module that does (§5a). Reaching it for anything at all counts — a
        // module that installs only sometimes is one that installs, which is
        // the safe direction (Q-082).
        if derived.modules.contains(PACKAGE_MODULE) {
            installing.push(format!("{id:?}"));
        }
        made_of.push_str(&derived.comments(id));
        // And the module's own name last. Two modules that reach each
        // other have one closure and would otherwise have one number --
        // which is not wrong, since a change to either invalidates both,
        // but a table with two identical rows reads like a mistake.
        let epoch = derived.with_name(id);
        let _ = writeln!(arms, "        {id:?} => {},", atomos_epoch::literal(&epoch));
    }
    // A module that is not in the table: the crate's root and the crates
    // beneath it, which is still a number that changes when anything under
    // it does.
    let fallback = epochs
        .of(&[atomos_epoch::source::ROOT])
        .unwrap_or_else(|error| atomos_epoch::stop(&error, "The modules' cache epochs"));
    made_of.push_str(&fallback.comments("_"));
    let fallback_parts = parts.listed(&fallback);
    print!("{}", epochs.instructions());

    let generated = format!(
        "{made_of}\
         /// What invalidates a module's cached results (§13).\n\
         ///\n\
         /// Generated by `build.rs` from the module's own source, everything in\n\
         /// this crate it reaches, the crates underneath and the package version.\n\
         /// A module that is not in the table gets the root's own number,\n\
         /// which is still a number that changes when anything under it does.\n\
         pub(crate) fn of(module: atomos_modulekit::module::ModuleId) -> [u8; 32] {{\n\
         \x20   match module.word() {{\n{arms}        _ => {},\n    }}\n}}\n\
         \n\
         {statics}\
         /// What a module's epoch is made of, part by part\n\
         /// (`atomos_epoch::Derived::parts`): what a build's record keeps, so\n\
         /// that the next build says which part moved. Each part one static,\n\
         /// which every module whose epoch has it shares.\n\
         pub(crate) fn parts(\n\
         \x20   module: atomos_modulekit::module::ModuleId,\n\
         ) -> &'static [&'static atomos_modulekit::registry::Part] {{\n\
         \x20   match module.word() {{\n{parted}        _ => {fallback_parts},\n    }}\n}}\n\
         \n\
         /// Whether a module's steps can install packages (Q-082): whether it\n\
         /// reaches the package module, worked out here from the same graph as\n\
         /// the epochs. A module that is not in the table is taken to install:\n\
         /// not knowing is not a reason to skip the question.\n\
         pub(crate) fn installs(module: atomos_modulekit::module::ModuleId) -> bool {{\n\
         \x20   !matches!(module.word(), {not_installing})\n}}\n",
        atomos_epoch::literal(&fallback.epoch),
        statics = parts.statics(),
        not_installing = not_installing(&identifiers, &installing),
    );
    atomos_epoch::generate("epochs.rs", &generated)
        .unwrap_or_else(|error| atomos_epoch::stop(&error, "The modules' cache epochs"));
}

/// Every part of the modules' epochs, each once: the parts of two modules'
/// epochs are often the same -- a crate beneath both -- and each is one
/// static in the generated file, which every module's list, a static of
/// its own, names.
#[derive(Default)]
struct Parts {
    /// Each part's static, by the part's name and SHA-256.
    named: BTreeMap<(String, [u8; 32]), String>,
    /// How many lists there are.
    lists: usize,
    /// Each static, in the order the parts were first named.
    written: String,
}

impl Parts {
    /// The parts of `derived`, as a reference to the static that lists
    /// references to their statics.
    fn listed(&mut self, derived: &atomos_epoch::Derived) -> String {
        let mut listed = Vec::new();
        for (part, digest) in &derived.parts {
            let next = format!("PART_{}", self.named.len());
            let name = self
                .named
                .entry((part.clone(), *digest))
                .or_insert_with(|| {
                    let _ = writeln!(
                        self.written,
                        "static {next}: atomos_modulekit::registry::Part = ({part:?}, {});",
                        atomos_epoch::literal(digest)
                    );
                    next
                });
            listed.push(format!("&{name}"));
        }
        let list = format!("PARTS_{}", self.lists);
        self.lists += 1;
        let _ = writeln!(
            self.written,
            "static {list}: [&atomos_modulekit::registry::Part; {}] = [{}];",
            listed.len(),
            listed.join(", ")
        );
        format!("&{list}")
    }

    /// Every part's static, in the order they were first named.
    fn statics(&self) -> &str {
        &self.written
    }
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

/// The `ID` a module declares, which is the name the cache key uses: a
/// module's, `ModuleId::new`, or a builder's the build facility alone runs,
/// `ModuleId::builder`, whose epoch is a module's all the same.
fn declared_id(text: &str) -> Option<String> {
    const DECLARATIONS: [&str; 2] = [
        "pub const ID: ModuleId = ModuleId::new(\"",
        "pub const ID: ModuleId = ModuleId::builder(\"",
    ];
    let (at, declaration) = DECLARATIONS
        .iter()
        .find_map(|declaration| text.find(declaration).map(|at| (at, declaration)))?;
    let rest = &text[at + declaration.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}
