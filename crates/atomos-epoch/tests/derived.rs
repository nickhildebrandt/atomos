// SPDX-License-Identifier: Apache-2.0

//! An epoch derived over a workspace of its own: what reaches it moves it,
//! and nothing else does (§13, decision 0159).
//!
//! The workspace: crate `a`, whose results the epochs are of; `b`, which
//! `a`'s resolver names; `c`, beneath `b` under a name of the workspace's
//! own; `d`, which `a` links and only a module the entry does not reach
//! names; `serde`, from a registry; `program`, a member nothing links. The
//! entry is `a`'s `run`, which reaches `resolve`, which reaches `version` --
//! the shape of the engine's step runner, its resolver and Debian's version
//! order. What cargo resolves is [`ROWS`], written down with the hash of the
//! lock and the manifests as the driver's generator writes it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_cargo::resolved;
use atomos_epoch::source::{Crate, ROOT};
use atomos_epoch::workspace::Workspace;
use atomos_epoch::{Derived, Epochs, Error};

/// The workspace, file by file.
const FILES: [(&str, &str); 18] = [
    (
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/a\", \"crates/b\", \"crates/c\", \"crates/d\", \
         \"crates/program\"]\n\n[workspace.dependencies]\na = { path = \"crates/a\" }\n\
         b = { path = \"crates/b\" }\nc-renamed = { path = \"crates/c\", package = \"c\" }\n\
         d = { path = \"crates/d\" }\nserde = \"1\"\n",
    ),
    (
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"0.1.0\"\n\
         dependencies = [\n \"b\",\n \"d\",\n \"serde\",\n \"tempfile\",\n]\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"c\",\n]\n\n\
         [[package]]\nname = \"c\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"d\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"program\"\nversion = \"0.1.0\"\ndependencies = [\n \"a\",\n]\n\n\
         [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"aaaa\"\n\n\
         [[package]]\nname = \"tempfile\"\nversion = \"3.0.0\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
         checksum = \"bbbb\"\n",
    ),
    (
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.100.1\"\n",
    ),
    (
        "crates/a/Cargo.toml",
        "[package]\nname = \"a\"\n\n[dependencies]\nb = { workspace = true }\n\
         d = { workspace = true }\nserde = { workspace = true }\n\n[dev-dependencies]\n\
         tempfile = \"3\"\n",
    ),
    (
        "crates/a/src/lib.rs",
        "pub mod other;\npub mod resolve;\npub mod run;\nmod version;\n\
         mod epoch {\n    include!(concat!(env!(\"OUT_DIR\"), \"/epoch.rs\"));\n}\n",
    ),
    (
        "crates/a/src/run.rs",
        "use crate::resolve;\npub fn run() { resolve::go(); serde::x(); }\n",
    ),
    (
        "crates/a/src/resolve.rs",
        "use crate::version::compare;\npub fn go() { compare(); b::thing(); }\n\
         #[cfg(test)]\nmod tests {\n    use crate::other;\n}\n",
    ),
    ("crates/a/src/version.rs", "pub fn compare() {}\n"),
    (
        "crates/a/src/other.rs",
        "pub fn other() { d::f(); crate::epoch::E; }\n",
    ),
    ("crates/a/data/table", "a table it compiles in\n"),
    (
        "crates/b/Cargo.toml",
        "[package]\nname = \"b\"\n\n[dependencies]\nc-renamed = { workspace = true }\n",
    ),
    (
        "crates/b/src/lib.rs",
        "pub fn thing() { c_renamed::y(); }\n\
         const NOTES: &str = include_str!(\"../../../docs/notes.md\");\n",
    ),
    ("crates/c/Cargo.toml", "[package]\nname = \"c\"\n"),
    ("crates/c/src/lib.rs", "pub fn y() {}\n"),
    ("crates/d/Cargo.toml", "[package]\nname = \"d\"\n"),
    ("crates/d/src/lib.rs", "pub fn f() {}\n"),
    (
        "crates/program/Cargo.toml",
        "[package]\nname = \"program\"\n",
    ),
    ("docs/notes.md", "what b compiles in from elsewhere\n"),
];

/// What cargo resolves in the workspace, as the driver's generator writes
/// it: the workspace builds `a` and the crates it links, and `unrelated`,
/// which nothing of `a` links; `program` builds `a`; `elsewhere` builds
/// `serde` and not `a`.
const ROWS: &str = "workspace\ta 0.1.0\t-\nworkspace\tb 0.1.0\t-\nworkspace\tc 0.1.0\t-\n\
                    workspace\td 0.1.0\t-\nworkspace\tserde 1.0.0\tstd\n\
                    workspace\tunrelated 1.0.0\tx\nprogram\ta 0.1.0\t-\n\
                    program\tserde 1.0.0\tstd\nelsewhere\tserde 1.0.0\talloc\n";

/// The resolved features of the workspace at `root` written down as
/// `rows`, with the hash of its lock and manifests as they are now: what
/// `cargo xtask build features` writes.
fn resolve(root: &Path, rows: &str) {
    let workspace = Workspace::read(root).expect("read");
    let inputs = resolved::inputs(root, workspace.members()).expect("hashed");
    let path = root.join(resolved::PATH);
    std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
    std::fs::write(
        path,
        format!("# the fixture's\ninputs\t{inputs:016x}\n{rows}"),
    )
    .expect("written");
}

/// The workspace in a directory of the test's own.
fn workspace() -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("atomos-epoch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    for (path, text) in FILES {
        let path = directory.path().join(path);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    resolve(directory.path(), ROWS);
    directory
}

/// The epoch of `a`'s `run`, as `a`'s build script would work it out.
fn run_epoch(root: &Path) -> Result<Derived, Error> {
    Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None)?.of(&["run"])
}

/// Names as a set, for a comparison that reads.
fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[test]
fn an_epoch_takes_in_what_its_entry_reaches_and_the_crates_beneath() {
    // Technique: example-based on a model workspace; oracle: §13's rule --
    // the modules the entry reaches transitively, the crates their code
    // names and every crate those link, as the lock and manifests say.
    let directory = workspace();
    let derived = run_epoch(directory.path()).expect("worked out");
    // `version` through `resolve`: the module the resolver uses is in.
    assert_eq!(derived.modules, set(&["resolve", "run", "version"]));
    assert_eq!(derived.named, set(&["b", "serde"]));
    assert_eq!(derived.ours, set(&["b", "c"]));
    assert_eq!(
        derived.pinned,
        ["serde 1.0.0 registry+https://github.com/rust-lang/crates.io-index aaaa"]
    );
    // `other` names `d` and the root's inline module, and is reached by
    // nothing but the resolver's test module, which no result runs.
    let other = Epochs::read(
        directory.path(),
        (&directory.path().join("crates/a"), "a"),
        "0.1.0",
        None,
    )
    .expect("read")
    .of(&["other"])
    .expect("worked out");
    assert_eq!(other.modules, set(&["epoch", "other"]));
    assert_eq!(other.ours, set(&["d"]));
}

#[test]
fn a_change_to_what_an_entry_reaches_is_a_new_epoch_and_any_other_change_is_not() {
    // Technique: mutation (one edit per reached and unreached place); the
    // breaker the brief asks for: a module the resolver uses left out of
    // the epoch keeps it under an edit of that module, and this fails.
    let directory = workspace();
    let root = directory.path();
    let before = run_epoch(root).expect("worked out").epoch;
    // Each edit written down as the gate holds every commit to: the
    // resolved features written anew from the lock and the manifests.
    let moved = |path: &str, text: &str| {
        let path = root.join(path);
        let was = std::fs::read(&path).expect("there");
        std::fs::write(&path, text).expect("changed");
        resolve(root, ROWS);
        let after = run_epoch(root).expect("worked out").epoch;
        std::fs::write(&path, was).expect("put back");
        resolve(root, ROWS);
        after != before
    };
    for reached in [
        "crates/a/src/version.rs",
        "crates/a/src/resolve.rs",
        "crates/a/src/run.rs",
        "crates/a/Cargo.toml",
        "crates/a/data/table",
        "crates/b/src/lib.rs",
        "crates/c/src/lib.rs",
        "docs/notes.md",
        "rust-toolchain.toml",
    ] {
        let comment = if Path::new(reached)
            .extension()
            .is_some_and(|kind| kind == "toml")
        {
            "#"
        } else {
            "//"
        };
        let text = format!(
            "{}\n{comment} changed\n",
            std::fs::read_to_string(root.join(reached)).expect("there")
        );
        assert!(
            moved(reached, &text),
            "{reached} changed and the epoch did not"
        );
    }
    for unreached in ["crates/a/src/other.rs", "crates/d/src/lib.rs"] {
        assert!(!moved(unreached, "pub fn changed() {}\n"), "{unreached}");
    }
    // A registry's crate at another checksum, and another package version.
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("there");
    assert!(moved("Cargo.lock", &lock.replace("aaaa", "cccc")));
    assert!(!moved("Cargo.lock", &lock.replace("bbbb", "cccc")));
    let other_version = Epochs::read(root, (&root.join("crates/a"), "a"), "0.2.0", None)
        .and_then(|mut epochs| epochs.of(&["run"]))
        .expect("worked out");
    assert_ne!(other_version.epoch, before);
}

#[test]
fn a_method_written_through_a_glob_import_is_in_the_epoch_of_who_reaches_its_type() {
    // Technique: mutation; oracle: the reverse edge of an `impl` (an
    // `impl` may live in any module of the crate, and is run by whoever
    // reaches the type) -- here for a type the file brings in by a glob,
    // which the reading cannot place by name.
    let directory = workspace();
    let root = directory.path();
    std::fs::write(
        root.join("crates/a/src/version.rs"),
        "pub struct Compared;\npub fn compare() {}\n",
    )
    .expect("a type");
    let widened = |body: &str| {
        std::fs::write(
            root.join("crates/a/src/other.rs"),
            format!(
                "use crate::version::*;\nimpl Compared {{ pub fn widened(&self) {{ {body} }} }}\n"
            ),
        )
        .expect("written");
        run_epoch(root).expect("worked out")
    };
    let before = widened("");
    assert!(before.modules.contains("other"), "{:?}", before.modules);
    assert_ne!(widened("compare();").epoch, before.epoch);
    // Through a glob of the crate's root, the type may be any module's:
    // every module reaches the file back.
    std::fs::write(
        root.join("crates/a/src/other.rs"),
        "use super::*;\nimpl Compared { pub fn widened(&self) {} }\n",
    )
    .expect("written");
    let rooted = run_epoch(root).expect("worked out");
    assert!(rooted.modules.contains("other"), "{:?}", rooted.modules);
}

#[test]
fn the_features_cargo_resolves_in_what_an_entry_links_are_in_its_epoch() {
    // Technique: mutation of the resolved features, the review's scenario
    // (finding 2): another member's manifest turns a feature of a
    // registry's crate on, as atomos-feeds would `serde_json`'s
    // `preserve_order`; oracle: cargo's unification -- a crate an entry
    // links compiled with other features is other code, in every root that
    // builds the entry, and only there.
    let directory = workspace();
    let root = directory.path();
    let before = run_epoch(root).expect("worked out");
    assert_eq!(before.roots, ["workspace", "program"]);
    let program = root.join("crates/program/Cargo.toml");
    std::fs::write(
        &program,
        "[package]\nname = \"program\"\n\n[dependencies]\n\
         serde = { workspace = true, features = [\"preserve_order\"] }\n",
    )
    .expect("written");
    // Written anew, the rows say what cargo now resolves.
    resolve(
        root,
        &ROWS.replace("serde 1.0.0\tstd", "serde 1.0.0\tpreserve_order,std"),
    );
    assert_ne!(run_epoch(root).expect("worked out").epoch, before.epoch);
    // The same edit, where cargo resolves it into a root that does not
    // build `a`: written anew, the epoch it had -- the manifest moves no
    // epoch itself, what cargo resolves from it does.
    resolve(
        root,
        &ROWS.replace(
            "elsewhere\tserde 1.0.0\talloc",
            "elsewhere\tserde 1.0.0\talloc,std",
        ),
    );
    assert_eq!(run_epoch(root).expect("worked out").epoch, before.epoch);
    // A crate nothing of `a` links, its features changed: the same.
    resolve(
        root,
        &ROWS.replace("unrelated 1.0.0\tx", "unrelated 1.0.0\ty"),
    );
    assert_eq!(run_epoch(root).expect("worked out").epoch, before.epoch);
    // The crate's own features, and those of a crate of the workspace
    // beneath: each another epoch.
    for row in ["workspace\ta 0.1.0\t", "workspace\tc 0.1.0\t"] {
        resolve(
            root,
            &ROWS.replace(&format!("{row}-"), &format!("{row}extra")),
        );
        assert_ne!(
            run_epoch(root).expect("worked out").epoch,
            before.epoch,
            "{row}"
        );
    }
}

#[test]
fn resolved_features_written_from_other_manifests_take_them_in_and_say_so() {
    // Technique: state transition -- written, a manifest edited and not
    // written anew, edited again, written anew; oracle: the decision on
    // finding 2 -- a stale file adds the lock's and the manifests' hash to
    // every epoch, and the build says which command writes it anew.
    let directory = workspace();
    let root = directory.path();
    let read = || Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None).expect("read");
    let mut epochs = read();
    let fresh = epochs.of(&["run"]).expect("worked out").epoch;
    let said = epochs.instructions();
    assert!(!said.contains("cargo:warning"), "{said}");
    for watched in epochs.watched() {
        let line = format!("cargo:rerun-if-changed={}\n", watched.display());
        assert!(said.contains(&line), "{line}");
    }

    let program = root.join("crates/program/Cargo.toml");
    let mut epochs_after = Vec::new();
    for edit in ["# one\n", "# two\n"] {
        let mut text = std::fs::read_to_string(&program).expect("there");
        text.push_str(edit);
        std::fs::write(&program, text).expect("edited");
        let mut epochs = read();
        epochs_after.push(epochs.of(&["run"]).expect("worked out").epoch);
        assert!(
            epochs.instructions().ends_with(
                "cargo:warning=crates/atomos-epoch/data/resolved-features.tsv was written from \
                 another Cargo.lock or member manifest; the cache epochs take in every manifest \
                 until `cargo xtask build features` writes it anew (\u{a7}13)\n"
            ),
            "{}",
            epochs.instructions()
        );
    }
    assert!(!epochs_after.contains(&fresh), "{epochs_after:?}");
    assert_ne!(epochs_after[0], epochs_after[1]);

    // Written anew: nothing it resolves changed, and the epoch is the one
    // it had.
    resolve(root, ROWS);
    let mut epochs = read();
    assert_eq!(epochs.of(&["run"]).expect("worked out").epoch, fresh);
    assert!(!epochs.instructions().contains("cargo:warning"));
}

#[test]
fn bytes_moved_from_one_file_into_the_next_are_a_new_epoch() {
    // Technique: example-based; oracle: the framing -- each file's path and
    // bytes are fields, so that a boundary moved is another input.
    let directory = workspace();
    let root = directory.path();
    let before = run_epoch(root).expect("worked out").epoch;
    std::fs::write(
        root.join("crates/a/src/run.rs"),
        "use crate::resolve;\npub fn run() { resolve::go(); serde::x(); }",
    )
    .expect("cut");
    std::fs::write(
        root.join("crates/a/src/version.rs"),
        "\npub fn compare() {}\n",
    )
    .expect("grown");
    assert_ne!(run_epoch(root).expect("worked out").epoch, before);
}

#[test]
fn what_an_epoch_is_made_of_is_watched_for_the_next_build() {
    // Technique: example-based; oracle: what cargo must rerun the build
    // script on -- each crate's directories, the manifests, the lock, the
    // toolchain and a file included from outside them.
    let directory = workspace();
    let root = directory.path();
    let mut epochs =
        Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None).expect("read");
    assert_eq!(epochs.this().place(), root.join("crates/a"));
    let run = epochs.of(&["run"]).expect("worked out");
    // Asked again, of the crates already read and the files already
    // hashed: the same number.
    assert_eq!(epochs.of(&["run"]).expect("worked out again"), run);
    // Exactly these: what the library trees of `a` and of the crates
    // beneath `run` are read from, file by file, `a`'s `data/` by its
    // directory, and the workspace's files -- `d`, which `run` does not
    // reach, not among them.
    let expected: BTreeSet<PathBuf> = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        resolved::PATH,
        "crates/a/Cargo.toml",
        "crates/b/Cargo.toml",
        "crates/c/Cargo.toml",
        "crates/d/Cargo.toml",
        "crates/program/Cargo.toml",
        "crates/a/src/lib.rs",
        "crates/a/src/other.rs",
        "crates/a/src/resolve.rs",
        "crates/a/src/run.rs",
        "crates/a/src/version.rs",
        "crates/a/data",
        "crates/b/src/lib.rs",
        "crates/c/src/lib.rs",
        "docs/notes.md",
    ]
    .iter()
    .map(|place| root.join(place))
    .collect();
    assert_eq!(epochs.watched(), expected);
}

#[test]
fn resolved_features_that_cannot_be_read_are_refused_and_named() {
    // Technique: error guessing, one refusal per cause; oracle: the
    // message names the file, and the line where it has one.
    let directory = workspace();
    let root = directory.path();
    let said = |error: &Error| atomos_error::said(error);
    let path = root.join(resolved::PATH);
    std::fs::write(&path, "workspace\ta 0.1.0\t-\n").expect("written");
    let refused = run_epoch(root).expect_err("no inputs line");
    assert!(
        said(&refused).ends_with(
            "resolved-features.tsv: line 2, \"\", is a file without its inputs line, which the \
             reading of what a crate links does not know"
        ),
        "{}",
        said(&refused)
    );
    std::fs::remove_file(&path).expect("removed");
    let refused = run_epoch(root).expect_err("no resolved features");
    assert!(
        said(&refused).ends_with(
            "resolved-features.tsv cannot be read: No such file or directory (os error 2)"
        ),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_varlink_file_named_through_the_namespace_is_followed_and_moves_the_epoch() {
    // Technique: mutation (one edit per place the include stands on);
    // oracle: decision 0319's one spelling -- `concat!` of literals and
    // `atomos_namespace::reverse_domain!` of literals names the file the
    // namespace's reverse domain makes, which the epoch reads and whose
    // crate the code names; any other macro, and a file not there, is
    // refused (§13).
    let said = |error: &Error| atomos_error::said(error);
    let directory = workspace();
    let root = directory.path();
    let write = |path: &str, text: &str| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    };
    let edited = |path: &str, from: &str, to: &str| {
        let text = std::fs::read_to_string(root.join(path)).expect("there");
        assert!(text.contains(from), "{path}");
        write(path, &text.replacen(from, to, 1));
    };
    // The namespace's crate, which `b` names, as the workspace's own.
    edited(
        "Cargo.toml",
        "\"crates/program\"]",
        "\"crates/program\", \"crates/atomos-namespace\"]",
    );
    edited(
        "Cargo.toml",
        "\nd = { path",
        "\natomos-namespace = { path = \"crates/atomos-namespace\" }\nd = { path",
    );
    edited(
        "Cargo.lock",
        "[[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \"c\",",
        "[[package]]\nname = \"atomos-namespace\"\nversion = \"0.1.0\"\n\n\
         [[package]]\nname = \"b\"\nversion = \"0.1.0\"\ndependencies = [\n \
         \"atomos-namespace\",\n \"c\",",
    );
    edited(
        "crates/b/Cargo.toml",
        "[dependencies]\n",
        "[dependencies]\natomos-namespace = { workspace = true }\n",
    );
    write(
        "crates/atomos-namespace/Cargo.toml",
        "[package]\nname = \"atomos-namespace\"\n",
    );
    write(
        "crates/atomos-namespace/src/lib.rs",
        "pub const REVERSE_DOMAIN: &str = \"de.ts13.atomos\";\n",
    );
    let interface = format!(
        "crates/b/data/{}.Scanner.varlink",
        atomos_namespace::REVERSE_DOMAIN
    );
    write(&interface, "interface de.ts13.atomos.Scanner\n");
    let include = "include_str!(concat!(\"../data/\", \
                   atomos_namespace::reverse_domain!(\"Scanner\"), \".varlink\"))";
    write(
        "crates/b/src/lib.rs",
        &format!("pub fn thing() {{ c_renamed::y(); }}\nconst SCANNER: &str = {include};\n"),
    );
    let rows = format!("workspace\tatomos-namespace 0.1.0\t-\n{ROWS}");
    resolve(root, &rows);
    let derived = run_epoch(root).expect("followed");
    assert!(
        derived.ours.contains("atomos-namespace"),
        "{:?}",
        derived.ours
    );
    let before = derived.epoch;
    // The interface's file, and the namespace's crate the prefix is
    // spelled in: each moves the epoch.
    for (path, text) in [
        (
            interface.as_str(),
            "interface de.ts13.atomos.Scanner\n# changed\n",
        ),
        (
            "crates/atomos-namespace/src/lib.rs",
            "pub const REVERSE_DOMAIN: &str = \"de.ts13.atomos.other\";\n",
        ),
    ] {
        let was = std::fs::read_to_string(root.join(path)).expect("there");
        write(path, text);
        resolve(root, &rows);
        assert_ne!(run_epoch(root).expect("worked out").epoch, before, "{path}");
        write(path, &was);
        resolve(root, &rows);
    }
    assert_eq!(run_epoch(root).expect("worked out").epoch, before);
    // The file not there: refused, by its path.
    std::fs::remove_file(root.join(&interface)).expect("removed");
    let refused = run_epoch(root).expect_err("an include of nothing");
    assert!(
        said(&refused).contains(".Scanner.varlink cannot be read"),
        "{}",
        said(&refused)
    );
    // Another macro of the namespace's: no epoch follows it.
    write(
        "crates/b/src/lib.rs",
        "pub fn thing() { c_renamed::y(); }\nconst SCANNER: &str = \
         include_str!(concat!(\"../data/\", atomos_namespace::name!(\"Scanner\")));\n",
    );
    let refused = run_epoch(root).expect_err("a macro no epoch follows");
    assert!(
        said(&refused).contains("atomos_namespace :: name !"),
        "{}",
        said(&refused)
    );
}

/// Verifies: REQ-BUILD-262. Technique: error guessing -- a module whose
/// file a build may look for elsewhere than the epoch does: one a
/// `cfg_attr` gives a path, at its own level or in a `cfg_attr` within it,
/// one declared in a file `include!` compiles in, and one a macro declares,
/// by its input or in its body. Oracle: the Reference's `path` attribute and `include!`, under which
/// rustc looks for neither file beside its declaration. The breaker: an
/// epoch that read past either would serve a result made of a file it
/// never read.
#[test]
fn a_module_whose_file_a_build_may_look_for_elsewhere_is_refused_and_named() {
    let directory = workspace();
    let root = directory.path();
    let said = |error: &Error| atomos_error::said(error);
    std::fs::write(
        root.join("crates/b/src/lib.rs"),
        "#[cfg_attr(unix, path = \"elsewhere.rs\")]\nmod here;\n",
    )
    .expect("written");
    let refused = run_epoch(root).expect_err("a path a build may set");
    assert!(
        said(&refused).contains("lib.rs includes #[cfg_attr ( unix , path = \"elsewhere.rs\" )]"),
        "{}",
        said(&refused)
    );
    std::fs::write(
        root.join("crates/b/src/lib.rs"),
        "include!(\"coded.rs\");\n",
    )
    .expect("written");
    std::fs::write(root.join("crates/b/src/coded.rs"), "mod within;\n").expect("written");
    let refused = run_epoch(root).expect_err("a module declared in included code");
    assert!(
        said(&refused).contains(
            "coded.rs declares the module within in code `include!` compiles in, whose file \
             no epoch can find"
        ),
        "{}",
        said(&refused)
    );
    // A module a macro declares: by its input, or in its body, whose file
    // rustc looks for where the macro is invoked; and a `path` a `cfg_attr`
    // within a `cfg_attr` sets.
    for (lib, form) in [
        (
            "macro_rules! unit { ($m:ident) => { mod $m; }; }\nunit!(codec);\n",
            "lib.rs includes mod $ m ; declared by a macro",
        ),
        (
            "macro_rules! unit { () => { mod codec; }; }\nunit!();\n",
            "lib.rs includes mod codec ; declared by a macro",
        ),
        (
            "#[cfg_attr(unix, cfg_attr(target_os = \"linux\", path = \"x.rs\"))]\nmod here;\n",
            "lib.rs includes #[cfg_attr ( unix , cfg_attr ( target_os = \"linux\" , path = \"x.rs\" ) )]",
        ),
    ] {
        std::fs::write(root.join("crates/b/src/lib.rs"), lib).expect("written");
        let refused = run_epoch(root).expect_err(form);
        assert!(said(&refused).contains(form), "{}", said(&refused));
    }
}

#[test]
fn what_no_epoch_can_be_worked_out_of_is_refused_and_named() {
    // Technique: error guessing, one refusal per cause; oracle: each
    // `Error`'s message names the place.
    let directory = workspace();
    let root = directory.path();
    let said = |error: &Error| atomos_error::said(error);

    let refused = Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None)
        .and_then(|mut epochs| epochs.of(&["nothing"]))
        .expect_err("no such module");
    assert!(
        said(&refused).starts_with("nothing is no module of the crate at "),
        "{}",
        said(&refused)
    );

    let refused = Epochs::read(root, (&root.join("crates/a"), "program"), "0.1.0", None)
        .expect_err("not linked by anything");
    assert!(
        said(&refused).contains("the lock builds program from a path"),
        "{}",
        said(&refused)
    );

    // A crate a module names that the workspace gives no place: no source
    // to read for it.
    let manifest = std::fs::read_to_string(root.join("crates/a/Cargo.toml")).expect("there");
    std::fs::write(
        root.join("crates/a/Cargo.toml"),
        manifest.replace("d = { workspace = true }", "program = { workspace = true }"),
    )
    .expect("written");
    std::fs::write(
        root.join("crates/a/src/other.rs"),
        "pub fn f() { program::g(); }",
    )
    .expect("written");
    let refused = Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None)
        .and_then(|mut epochs| epochs.of(&["other"]))
        .expect_err("named, and not the workspace's");
    assert!(
        said(&refused).contains("the lock builds program from a path"),
        "{}",
        said(&refused)
    );
    std::fs::write(root.join("crates/a/Cargo.toml"), manifest).expect("put back");

    std::fs::write(
        root.join("crates/b/src/lib.rs"),
        "const A: &str = include_str!(env!(\"X\"));",
    )
    .expect("written");
    let refused = run_epoch(root).expect_err("an include no epoch follows");
    assert!(
        said(&refused).contains("lib.rs includes env ! ( \"X\" )"),
        "{}",
        said(&refused)
    );

    std::fs::write(
        root.join("crates/b/src/lib.rs"),
        "const A: &str = include_str!(\"gone\");",
    )
    .expect("written");
    let refused = run_epoch(root).expect_err("an include of nothing");
    assert!(
        said(&refused).contains("crates/b/src/gone cannot be read"),
        "{}",
        said(&refused)
    );

    let manifest = std::fs::read_to_string(root.join("crates/b/Cargo.toml")).expect("there");
    std::fs::write(root.join("crates/b/Cargo.toml"), "[replace]\n").expect("written");
    let refused = Workspace::read(root).expect_err("a manifest the reading refuses");
    assert!(
        said(&refused).contains("crates/b/Cargo.toml: line 1"),
        "{}",
        said(&refused)
    );
    std::fs::write(root.join("crates/b/Cargo.toml"), manifest).expect("put back");

    std::fs::remove_dir_all(root.join("crates/c/src")).expect("removed");
    let refused = Crate::read(&root.join("crates/c"), Path::new("src/lib.rs"), &[], None)
        .expect_err("no library");
    assert!(
        said(&refused).contains("crates/c/src/lib.rs cannot be read"),
        "{}",
        said(&refused)
    );

    // The members found by a glob, as Cargo finds them: the same five; a
    // directory the glob finds without a manifest, refused as Cargo
    // refuses it.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("there");
    let globbed = manifest.replacen(
        "members = [\"crates/a\", \"crates/b\", \"crates/c\", \"crates/d\", \
         \"crates/program\"]",
        // The resolved features' directory is no member: excluded.
        "members = [\"crates/*\"]\nexclude = [\"crates/atomos-epoch\"]",
        1,
    );
    assert_ne!(globbed, manifest);
    std::fs::write(root.join("Cargo.toml"), globbed).expect("written");
    let workspace = Workspace::read(root).expect("members found by a glob");
    assert_eq!(
        workspace.members(),
        [
            "crates/a",
            "crates/b",
            "crates/c",
            "crates/d",
            "crates/program"
        ]
        .map(Path::new)
    );
    std::fs::create_dir(root.join("crates/empty")).expect("made");
    let refused = Workspace::read(root).expect_err("a member without a manifest");
    assert!(
        said(&refused).contains("cannot be found as Cargo finds them")
            && said(&refused)
                .ends_with("crates/empty is a member, by \"crates/*\", and holds no Cargo.toml"),
        "{}",
        said(&refused)
    );

    std::fs::remove_file(root.join("Cargo.toml")).expect("removed");
    let refused = Workspace::read(root).expect_err("no manifest");
    assert!(
        said(&refused).contains("Cargo.toml cannot be read"),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_lock_that_pins_no_dependency_or_is_no_lock_is_refused_and_named() {
    // Technique: error guessing, one refusal per cause; oracle: each
    // `Error`'s message names the lock and what it does not pin.
    let directory = workspace();
    let root = directory.path();
    let said = |error: &Error| atomos_error::said(error);

    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("there");
    std::fs::write(
        root.join("Cargo.lock"),
        lock.replace(" \"c\",\n", " \"e\",\n"),
    )
    .expect("written");
    let refused = Workspace::read(root).expect_err("a dependency not pinned");
    assert_eq!(
        said(&refused),
        "the lock has b depend on e, which it does not pin exactly once"
    );

    std::fs::write(root.join("Cargo.lock"), "[workspace]\n").expect("written");
    let refused = Workspace::read(root).expect_err("no lock");
    assert!(
        matches!(refused, Error::Locked { .. })
            && said(&refused).ends_with("Cargo.lock: line 1 is not one cargo writes into a lock"),
        "{}",
        said(&refused)
    );
}

#[test]
fn a_crate_s_modules_are_its_top_level_files_directories_and_inline_modules() {
    // Technique: example-based; oracle: the Reference's module tree --
    // `x.rs` and `x/` are the module `x`, `lib.rs` the root, an inline
    // module of the root a module of its own.
    let directory = tempfile::Builder::new()
        .prefix("atomos-epoch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let place = directory.path();
    for (path, text) in [
        (
            "src/lib.rs",
            "mod a;\nmod b;\nmod gen { use super::a; }\npub use b::T;\n\
             mod made {\n    include!(\"made.rs\");\n}\n",
        ),
        ("src/a.rs", "use crate::Thing;\n"),
        ("src/made.rs", "pub fn m() -> super::b::T { super::b::T }\n"),
        ("src/b/mod.rs", "mod c;\npub struct T;\n"),
        (
            "src/b/c.rs",
            "use super::super::a;\nconst X: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data/x\"));\n",
        ),
        ("src/b/notes.txt", "no Rust"),
        ("data/x", "x"),
        ("build.rs", "fn main() {}"),
    ] {
        let path = place.join(path);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    let library = Path::new("src/lib.rs");
    let read = Crate::read(place, library, &[], None).expect("read");
    let modules: Vec<&String> = read.modules().keys().collect();
    assert_eq!(modules, ["a", "b", ROOT, "gen", "made"]);
    // Code `include!` compiles in an inline module is read as deep as it
    // stands there: its `super` is the root.
    assert_eq!(read.modules()["made"].reaches, set(&["b"]));
    assert!(
        read.modules()["made"]
            .files
            .contains(&place.join("src/made.rs")),
        "{:?}",
        read.modules()["made"].files
    );
    // A path to an item of the root reaches the root, which reaches `b`.
    assert_eq!(read.modules()["a"].reaches, set(&[ROOT]));
    assert_eq!(read.modules()[ROOT].reaches, set(&["b"]));
    assert_eq!(read.modules()["gen"].reaches, set(&["a"]));
    let files: Vec<PathBuf> = read.modules()["b"].files.iter().cloned().collect();
    assert_eq!(
        files,
        [
            place.join("data/x"),
            place.join("src/b/c.rs"),
            place.join("src/b/mod.rs")
        ]
    );
    assert_eq!(
        read.shared(),
        [place.join("build.rs"), place.join("data/x")]
    );
    assert_eq!(
        read.closure(&["gen"]).expect("closed").modules,
        set(&["a", "b", ROOT, "gen"])
    );
    assert!(read.names().is_empty());
    assert_eq!(read.files().len(), 7);

    // The tree of another root, a program's, read from it alone: `b`,
    // which only the library declares, is no module of it; a module that
    // implements something for an item of the root reaches back to it.
    std::fs::write(
        place.join("src/a.rs"),
        "impl crate::Thing for X {}\nimpl crate::Other {}\n",
    )
    .expect("written");
    std::fs::write(place.join("src/main.rs"), "mod a;\nmod g;").expect("written");
    std::fs::write(place.join("src/g.rs"), "use crate::*;").expect("written");
    let read = Crate::read(place, Path::new("src/main.rs"), &[], None).expect("read");
    let modules: Vec<&String> = read.modules().keys().collect();
    assert_eq!(modules, ["a", ROOT, "g"]);
    assert_eq!(read.modules()[ROOT].reaches, set(&["a"]));
    // A glob through the top level reaches every module.
    assert_eq!(read.modules()["g"].reaches, set(&["a", ROOT, "g"]));
    assert_eq!(
        atomos_epoch::source::normal(Path::new("./a/./b/../c/../../../d")),
        Path::new("../d")
    );
}

/// Verifies: REQ-BUILD-728. Technique: partition of where a `tests.rs` is
/// and how its module's file declares it -- beside a `mod.rs`, below a
/// leaf's folder, beside the root, and declared without `#[cfg(test)]`.
/// Oracle: the Reference's module tree (`mod tests;` takes its body from
/// `tests.rs`) and CONTRIBUTING.md 5d rule 29 (a test module runs in no
/// result of the build, so neither its file nor its reach is a module's:
/// written inline or in a file of its own, a changed test moves no epoch).
#[test]
fn a_test_module_in_a_file_of_its_own_is_no_file_of_its_module_and_reaches_nothing() {
    let directory = tempfile::Builder::new()
        .prefix("atomos-epoch-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let place = directory.path();
    let tests = "use crate::a;\nuse crate::Thing;\n";
    for (path, text) in [
        (
            "src/lib.rs",
            "mod a;\nmod b;\nmod c;\nmod d;\n\n#[cfg(test)]\nmod tests;\n",
        ),
        ("src/tests.rs", tests),
        ("src/a.rs", "pub fn f() {}\n"),
        (
            "src/b/mod.rs",
            "pub fn g() {}\n\n#[cfg(test)]\nmod tests;\n",
        ),
        ("src/b/tests.rs", tests),
        ("src/c.rs", "pub fn h() {}\n\n#[cfg(test)]\nmod tests;\n"),
        ("src/c/tests.rs", tests),
        ("src/d/mod.rs", "pub mod tests;\n"),
        ("src/d/tests.rs", tests),
    ] {
        let path = place.join(path);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
    let read = Crate::read(place, Path::new("src/lib.rs"), &[], None).expect("read");
    let modules: Vec<&String> = read.modules().keys().collect();
    assert_eq!(modules, ["a", "b", "c", ROOT, "d"]);
    for (module, file) in [
        ("b", "src/b/mod.rs"),
        ("c", "src/c.rs"),
        (ROOT, "src/lib.rs"),
    ] {
        assert!(read.modules()[module].reaches.is_empty(), "{module}");
        let expected = BTreeSet::from([place.join(file)]);
        assert_eq!(read.modules()[module].files, expected, "{module}");
    }
    // A `tests` module the build compiles is code like any other.
    assert_eq!(read.modules()["d"].reaches, set(&["a", ROOT]));
    assert!(
        read.modules()["d"]
            .files
            .contains(&place.join("src/d/tests.rs"))
    );
}

#[test]
fn the_checked_in_resolved_features_were_written_from_this_workspace() {
    // Technique: consistency check against the repository; oracle: the
    // driver's generator (`cargo xtask build features`), which takes the members
    // from cargo's own metadata -- the file the gate holds byte for byte to
    // what cargo resolves records the inputs this crate works out from its
    // reading of the root manifest, or the two member lists differ and
    // every build would take the file for stale.
    let root = atomos_epoch::workspace_directory();
    let workspace = Workspace::read(root).expect("the repository's workspace");
    let text = std::fs::read_to_string(root.join(resolved::PATH)).expect("checked in");
    let read = resolved::read(&text).expect("read");
    assert_eq!(
        read.inputs,
        resolved::inputs(root, workspace.members()).expect("hashed"),
        "{} was written from another lock or manifest: `{}` writes it anew",
        resolved::PATH,
        resolved::REGENERATE
    );
    let roots: Vec<&str> = read.roots.iter().map(|(root, _)| root.as_str()).collect();
    assert_eq!(roots[..3], ["workspace", "workspace-tests", "release"]);
    assert!(roots.contains(&"atomos-cli"), "{roots:?}");
}

/// The secret scan's patterns, and the feature that builds the scan and
/// its regular expressions: a tool's, which no shipped program links.
const SCAN: (&str, &str) = ("atomos-secret-patterns", "scan");

/// The roots of `resolved` that ship: every one but the workspace's own
/// two, which build the tools and the tests. The one place the rule is
/// written.
fn shipped(
    resolved: &resolved::Resolved,
) -> impl Iterator<Item = &(String, Vec<(String, String)>)> {
    resolved
        .roots
        .iter()
        .filter(|(root, _)| root != "workspace" && root != resolved::WITH_TESTS)
}

/// The [`shipped`] roots of `resolved` that turn [`SCAN`]'s feature on in
/// its crate.
fn shipped_with_the_scan(resolved: &resolved::Resolved) -> Vec<&str> {
    let (package, feature) = SCAN;
    shipped(resolved)
        .filter(|(_, rows)| {
            rows.iter().any(|(built, features)| {
                built.split_once(' ').map(|(name, _)| name) == Some(package)
                    && features.split(',').any(|on| on == feature)
            })
        })
        .map(|(root, _)| root.as_str())
        .collect()
}

/// Verifies: REQ-SEC-286. Technique: partition of the roots -- the
/// workspace's two and the others, each with the scan's feature on, off,
/// or the crate not built. Oracle: the specification -- the workspace's
/// two build the scan for the tools and the tests and are never named;
/// every other root is shipped, and named exactly where it turns the scan
/// on.
#[test]
fn a_root_is_shipped_unless_it_is_the_workspace_s_and_named_where_it_builds_the_scan() {
    let (package, feature) = SCAN;
    let built = format!("{package} 0.1.0");
    let root = |name: &str, features: &str| {
        (
            name.to_owned(),
            vec![
                ("memchr 2.7.4".to_owned(), "std".to_owned()),
                (built.clone(), features.to_owned()),
            ],
        )
    };
    let mut other = root("tools", resolved::NONE);
    other.1.pop();
    let read = resolved::Resolved {
        inputs: 0,
        roots: vec![
            root("workspace", feature),
            root(resolved::WITH_TESTS, feature),
            root("release", resolved::NONE),
            root("atomos-cli", &format!("std,{feature}")),
            root("atomos-manual-build", &format!("{feature}-like")),
            other,
        ],
    };
    let names: Vec<&str> = shipped(&read).map(|(root, _)| root.as_str()).collect();
    assert_eq!(
        names,
        ["release", "atomos-cli", "atomos-manual-build", "tools"]
    );
    assert_eq!(shipped_with_the_scan(&read), ["atomos-cli"]);
}

/// Verifies: REQ-SEC-286. Technique: consistency check against the
/// repository's resolved features, and its breaker: the same file with the
/// release's row of the scan's patterns turned to `scan`. Oracle: the
/// specification -- a field of text is judged by the always-built list of
/// token forms, and no shipped program builds the scan, its regular
/// expressions among it: every shipped root builds the crate with no
/// feature, and a root that turns the scan on is named.
#[test]
fn no_shipped_root_builds_the_secret_scan() {
    let root = atomos_epoch::workspace_directory();
    let text = std::fs::read_to_string(root.join(resolved::PATH)).expect("checked in");
    let read = resolved::read(&text).expect("read");
    let (package, feature) = SCAN;
    let names: Vec<&str> = shipped(&read).map(|(root, _)| root.as_str()).collect();
    assert_eq!(names, ["release", "atomos-cli", "atomos-manual-build"]);
    assert_eq!(shipped_with_the_scan(&read), Vec::<&str>::new());
    // The breaker: the release root turning the scan on is named, and the
    // workspace's roots, which build it for the tools, are not.
    let (release, none) = (
        format!("release\t{package} "),
        format!("\t{}", resolved::NONE),
    );
    let turned: String = text
        .lines()
        .map(|line| match line.strip_suffix(&none) {
            Some(row) if line.starts_with(&release) => format!("{row}\t{feature}\n"),
            _ => format!("{line}\n"),
        })
        .collect();
    assert_ne!(turned, text);
    let turned = resolved::read(&turned).expect("read");
    assert_eq!(shipped_with_the_scan(&turned), ["release"]);
}

/// `a`'s library with two modules more, `realiser_one` and `realiser_two`,
/// declared.
fn declare_realisers(root: &Path) {
    let library = root.join("crates/a/src/lib.rs");
    let text = std::fs::read_to_string(&library).expect("there");
    std::fs::write(
        library,
        format!("mod realiser_one;\nmod realiser_two;\n{text}"),
    )
    .expect("declared");
}

/// The epochs of `a`'s modules named `realiser_...`, apart.
fn realisers(root: &Path) -> Result<std::collections::BTreeMap<String, Derived>, Error> {
    Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None)?.apart("realiser_")
}

/// Verifies: REQ-BUILD-728. Technique: metamorphic, one edit per kind's module
/// and one of the code both reach. Oracle: decision 0275 point 7 (a
/// resource's key is its realiser's epoch: a comment in one kind's
/// realiser moves that realiser's epoch alone; what both reach moves both).
#[test]
fn each_kind_s_module_has_an_epoch_of_its_own_that_only_its_reach_moves() {
    let directory = workspace();
    let root = directory.path();
    let write = |path: &str, text: &str| {
        std::fs::write(root.join(path), text).expect("written");
    };
    declare_realisers(root);
    write(
        "crates/a/src/realiser_one.rs",
        "use crate::version::compare;\npub fn one() { compare(); }\n",
    );
    write("crates/a/src/realiser_two.rs", "pub fn two() {}\n");
    let before = realisers(root).expect("worked out");
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        ["realiser_one", "realiser_two"]
    );
    assert_eq!(
        before["realiser_one"].modules,
        set(&["realiser_one", "version"])
    );
    assert_ne!(before["realiser_one"].epoch, before["realiser_two"].epoch);

    write(
        "crates/a/src/realiser_two.rs",
        "// A comment in the second kind's code.\npub fn two() {}\n",
    );
    let commented = realisers(root).expect("worked out");
    assert_eq!(
        commented["realiser_one"].epoch,
        before["realiser_one"].epoch
    );
    assert_ne!(
        commented["realiser_two"].epoch,
        before["realiser_two"].epoch
    );

    write(
        "crates/a/src/version.rs",
        "pub fn compare() { let _ = 1; }\n",
    );
    let shared = realisers(root).expect("worked out");
    assert_ne!(
        shared["realiser_one"].epoch,
        commented["realiser_one"].epoch
    );
    assert_eq!(
        shared["realiser_two"].epoch,
        commented["realiser_two"].epoch
    );
}

/// Verifies: REQ-BUILD-728. Technique: partition -- one kind's module
/// calling another's. Oracle: decision 0275 point 7 (no realiser reaches
/// another kind's realiser), said naming both.
#[test]
fn a_kind_s_module_that_reaches_another_kind_s_is_refused_naming_both() {
    let directory = workspace();
    let root = directory.path();
    declare_realisers(root);
    std::fs::write(
        root.join("crates/a/src/realiser_one.rs"),
        "pub fn one() { crate::realiser_two::two(); }\n",
    )
    .expect("written");
    std::fs::write(
        root.join("crates/a/src/realiser_two.rs"),
        "pub fn two() {}\n",
    )
    .expect("written");
    let refused = realisers(root).expect_err("one reaches the other");
    assert!(
        matches!(&refused, Error::Reaches { module, reached }
            if module == "realiser_one" && *reached == set(&["realiser_two"])),
        "{refused:?}"
    );
    assert_eq!(
        refused.to_string(),
        "realiser_one reaches realiser_two, each of which makes another kind of result: a \
         change to one would move the other's epoch, so a module of one kind reaches no module \
         of another (\u{a7}13)"
    );
}

/// The parts in which two epochs differ, by their names.
fn moved_parts(before: &Derived, after: &Derived) -> Vec<String> {
    after
        .parts
        .iter()
        .filter(|part| !before.parts.contains(part))
        .map(|(name, _)| name.clone())
        .collect()
}

/// `b` given a program beside its library -- `main.rs`, and `sys.rs`,
/// which only the program declares -- and a library tree of four more
/// files: `x.rs`, which declares `x/y.rs`, which includes a table from
/// outside the crate; `feat.rs`, declared behind a feature; and `twice.rs`,
/// declared once for each of two `cfg`s.
fn with_a_program_beside_b_s_library(root: &Path) {
    for (path, text) in [
        (
            "crates/b/src/lib.rs",
            "pub fn thing() { c_renamed::y(); }\n\
             const NOTES: &str = include_str!(\"../../../docs/notes.md\");\n\
             mod x;\n#[cfg(feature = \"f\")]\nmod feat;\n\
             #[cfg(unix)]\nmod twice;\n#[cfg(not(unix))]\nmod twice;\n\
             #[cfg(unix)]\ninclude!(\"table.rs\");\n#[cfg(not(unix))]\ninclude!(\"table.rs\");\n",
        ),
        (
            "crates/b/src/table.rs",
            "mod coded {\n    const CODED: &str = include_str!(\"../../../docs/coded.txt\");\n}\n",
        ),
        ("docs/coded.txt", "coded\n"),
        (
            "crates/b/src/main.rs",
            "mod sys;\nfn main() { b::thing(); sys::go(); }\n",
        ),
        ("crates/b/src/sys.rs", "pub fn go() {}\n"),
        ("crates/b/src/x.rs", "mod y;\n"),
        (
            "crates/b/src/x/y.rs",
            "pub fn y() {}\nconst TABLE: &[u8] = include_bytes!(\"../../../../docs/table.bin\");\n",
        ),
        ("crates/b/src/feat.rs", "pub fn f() {}\n"),
        ("crates/b/src/twice.rs", "pub fn t() {}\n"),
        ("docs/table.bin", "a table\n"),
    ] {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("in a directory")).expect("made");
        std::fs::write(path, text).expect("written");
    }
}

/// Verifies: REQ-BUILD-260. Technique: mutation, one edit per file of a
/// crate beneath -- its program's root, a module only the program
/// declares, a module the library declares, one nested under it, one
/// behind a feature, one declared once for each of two `cfg`s, a file one
/// of them includes, and a file `include!` compiles in as code and the one
/// that includes in turn. Oracle: rustc's module tree -- what a crate that
/// links the library compiles is the library's tree and what it includes,
/// and nothing of the program. The breakers: an epoch that skips a module
/// the library declares keeps its number under that module's edit, and
/// this fails; one that reads `src/` whole moves under the program's, and
/// this fails.
#[test]
fn of_a_crate_beneath_an_epoch_takes_in_its_library_s_tree_and_none_of_its_program() {
    let directory = workspace();
    let root = directory.path();
    with_a_program_beside_b_s_library(root);
    let before = run_epoch(root).expect("worked out");
    let after = |path: &str| {
        let path = root.join(path);
        let was = std::fs::read(&path).expect("there");
        let mut changed = was.clone();
        changed.extend_from_slice(b"\n// changed\n");
        std::fs::write(&path, &changed).expect("changed");
        let after = run_epoch(root).expect("worked out");
        std::fs::write(&path, was).expect("put back");
        after
    };
    for program in ["crates/b/src/main.rs", "crates/b/src/sys.rs"] {
        assert_eq!(after(program).epoch, before.epoch, "{program}");
    }
    for library in [
        "crates/b/src/lib.rs",
        "crates/b/src/x.rs",
        "crates/b/src/x/y.rs",
        "crates/b/src/feat.rs",
        "crates/b/src/twice.rs",
        "docs/table.bin",
        "docs/notes.md",
        "crates/b/src/table.rs",
        "docs/coded.txt",
    ] {
        let moved = after(library);
        assert_ne!(moved.epoch, before.epoch, "{library}");
        // And the epoch says where: the files of `b`, and nothing else.
        assert_eq!(moved_parts(&before, &moved), ["crate b"], "{library}");
    }
    assert_eq!(run_epoch(root).expect("worked out").epoch, before.epoch);
}

/// Verifies: REQ-BUILD-260. Technique: state
/// transition -- a module declared and its file not there, then written.
/// Oracle: rustc, which compiles a module's file where it is declared and
/// a build turns it on, and needs none where a build does not; the epoch
/// reads it once it is there, and the build script is told to look.
#[test]
fn a_module_declared_without_its_file_is_awaited_and_read_once_it_is_there() {
    let directory = workspace();
    let root = directory.path();
    std::fs::write(
        root.join("crates/b/src/lib.rs"),
        "pub fn thing() { c_renamed::y(); }\n\
         const NOTES: &str = include_str!(\"../../../docs/notes.md\");\n\
         #[cfg(windows)]\nmod elsewhere { mod absent; }\n",
    )
    .expect("written");
    let mut epochs =
        Epochs::read(root, (&root.join("crates/a"), "a"), "0.1.0", None).expect("read");
    let before = epochs.of(&["run"]).expect("worked out");
    // Where its file would be is no directory yet: the nearest that is.
    assert!(
        epochs.watched().contains(&root.join("crates/b/src")),
        "{:?}",
        epochs.watched()
    );
    std::fs::create_dir_all(root.join("crates/b/src/elsewhere")).expect("made");
    std::fs::write(root.join("crates/b/src/elsewhere/absent.rs"), "fn a() {}\n").expect("written");
    let after = run_epoch(root).expect("worked out");
    assert_eq!(moved_parts(&before, &after), ["crate b"]);
}

/// The workspace's manifest, `edit` applied to it, the resolved features
/// written anew from it as the gate holds every commit to; `rows` what
/// cargo resolves then.
fn manifest_edited(root: &Path, edit: fn(&str) -> String, rows: &str) {
    let path = root.join("Cargo.toml");
    let text = std::fs::read_to_string(&path).expect("there");
    let edited = edit(&text);
    assert_ne!(edited, text, "an edit that changes the manifest");
    std::fs::write(&path, edited).expect("edited");
    resolve(root, rows);
}

/// One edit of the workspace's manifest: what it is, and the edit.
type Edit = (&'static str, fn(&str) -> String);

/// A workspace whose manifest says an edition and a release profile, its
/// manifest's text and its epoch.
fn with_a_framed_manifest() -> (tempfile::TempDir, String, Derived) {
    let directory = workspace();
    let root = directory.path();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("there");
    let full = format!(
        "{manifest}\n[workspace.package]\nedition = \"2024\"\n\n\
         [profile.release]\nopt-level = 3\noverflow-checks = false\npanic = \"abort\"\n"
    );
    std::fs::write(root.join("Cargo.toml"), &full).expect("written");
    resolve(root, ROWS);
    let before = run_epoch(root).expect("worked out");
    (directory, full, before)
}

/// Verifies: REQ-BUILD-260. Technique: mutation, one edit of the
/// workspace's manifest per kind the epoch leaves out -- a member, an entry
/// by its path and version, a comment -- each from the manifest as it was.
/// Oracle: Cargo's reference -- what says only which crates there are and
/// where changes no crate's compiled code. The breaker: an epoch that takes
/// the manifest whole moves under each.
#[test]
fn of_the_workspace_s_manifest_an_epoch_leaves_out_which_crates_there_are_and_where() {
    let (directory, full, before) = with_a_framed_manifest();
    let root = directory.path();
    // A member added, with its entry by its path, and a comment: no part
    // moves. The lock and what cargo resolves name the member too, as the
    // gate holds them to.
    let member = root.join("crates/e");
    std::fs::create_dir_all(member.join("src")).expect("made");
    std::fs::write(member.join("Cargo.toml"), "[package]\nname = \"e\"\n").expect("written");
    std::fs::write(member.join("src/lib.rs"), "pub fn e() {}\n").expect("written");
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("there");
    std::fs::write(
        root.join("Cargo.lock"),
        format!("{lock}\n[[package]]\nname = \"e\"\nversion = \"0.1.0\"\n"),
    )
    .expect("written");
    let kept: [Edit; 3] = [
        ("a member", |text| {
            text.replacen(
                "\"crates/program\"]",
                "\"crates/program\", \"crates/e\"]",
                1,
            )
        }),
        ("an entry by its path and version", |text| {
            text.replacen(
                "serde = \"1\"\n",
                "serde = \"1\"\ne = { path = \"crates/e\", version = \"0.1.0\" }\n",
                1,
            )
        }),
        ("a comment", |text| {
            text.replacen(
                "[workspace]\n",
                "# the fixture's workspace\n[workspace]  \n",
                1,
            )
        }),
    ];
    let rows = ROWS.replacen(
        "workspace\tunrelated",
        "workspace\te 0.1.0\t-\nworkspace\tunrelated",
        1,
    );
    for (what, edit) in kept {
        manifest_edited(root, edit, &rows);
        assert_eq!(run_epoch(root).expect("worked out"), before, "{what}");
        std::fs::write(root.join("Cargo.toml"), &full).expect("put back");
        resolve(root, ROWS);
    }
}

/// Verifies: REQ-BUILD-260. Technique: mutation, one edit of the
/// workspace's manifest per kind the epoch takes in -- a profile's
/// `opt-level`, `overflow-checks` and `panic`, `[workspace.package]`'s
/// edition, `resolver`, a registry's entry's features and version, a path
/// entry's features -- each from the manifest as it was. Oracle: Cargo's
/// reference -- each changes what a crate compiles to. The breaker: an
/// epoch that leaves out more keeps its number under one of them.
#[test]
fn of_the_workspace_s_manifest_an_epoch_takes_in_what_changes_what_is_compiled() {
    let (directory, full, before) = with_a_framed_manifest();
    let root = directory.path();
    // The manifest's part moves, and only it -- the features written anew
    // say what cargo resolved before, so that it is the manifest's own text
    // the epoch takes in.
    let moved: [Edit; 8] = [
        ("opt-level", |text| {
            text.replacen("opt-level = 3", "opt-level = 2", 1)
        }),
        ("overflow-checks", |text| {
            text.replacen("overflow-checks = false", "overflow-checks = true", 1)
        }),
        ("panic", |text| {
            text.replacen("panic = \"abort\"", "panic = \"unwind\"", 1)
        }),
        ("edition", |text| {
            text.replacen("edition = \"2024\"", "edition = \"2021\"", 1)
        }),
        ("resolver", |text| {
            text.replacen("[workspace]\n", "[workspace]\nresolver = \"3\"\n", 1)
        }),
        ("a registry's entry's features", |text| {
            text.replacen(
                "serde = \"1\"\n",
                "serde = { version = \"1\", features = [\"derive\"] }\n",
                1,
            )
        }),
        ("a registry's entry's version", |text| {
            text.replacen("serde = \"1\"\n", "serde = \"1.1\"\n", 1)
        }),
        ("a path entry's features", |text| {
            text.replacen(
                "d = { path = \"crates/d\" }",
                "d = { path = \"crates/d\", features = [\"more\"] }",
                1,
            )
        }),
    ];
    for (what, edit) in moved {
        manifest_edited(root, edit, ROWS);
        let after = run_epoch(root).expect("worked out");
        assert_eq!(moved_parts(&before, &after), ["manifest"], "{what}");
        std::fs::write(root.join("Cargo.toml"), &full).expect("put back");
        resolve(root, ROWS);
    }
}

/// Verifies: REQ-BUILD-260. Technique: error guessing -- a
/// `[patch.crates-io]` row added to the manifest. Oracle: decision 0159 --
/// a `[patch]` has no rule that allows it, so the manifest is refused whole
/// and no build stands on it. The breaker: an epoch that read past it.
#[test]
fn a_crate_put_in_place_of_a_registry_s_refuses_the_manifest() {
    let (directory, full, _) = with_a_framed_manifest();
    let root = directory.path();
    std::fs::write(
        root.join("Cargo.toml"),
        format!("{full}\n[patch.crates-io]\nserde = {{ path = \"crates/d\" }}\n"),
    )
    .expect("written");
    let refused = run_epoch(root).expect_err("a crate put in place of another");
    assert!(
        atomos_error::said(&refused)
            .contains("a crate put in place of a registry's, which no rule allows"),
        "{}",
        atomos_error::said(&refused)
    );
}
