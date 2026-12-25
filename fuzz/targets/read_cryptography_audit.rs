// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-CI-39. Technique: property. Oracle: invariant.
//! What the `contract` stage's cryptography audit reads (CONTRIBUTING §4,
//! decision 0074; `atomos_conformance::cryptography`): `cargo metadata`'s
//! document, read by `atomos_ci::deps::metadata::read` and made a graph by
//! `atomos_ci::cryptography::graph`; the table of the
//! cryptography crates and that of the dependents, the policy's standing
//! exceptions and a Rust file of a member, read by `Audit::read` and its
//! findings. Whoever changes the checkout writes the
//! tables and the file; Cargo writes the document. Whatever they are, the
//! document is a graph or refused, the audit reads or says what it could
//! not, it asks for directories alone, and every finding has a place and
//! a reason.
//!
//! Checksums: none.

use std::path::Path;

use atomos_conformance::Tree;
use atomos_conformance::cryptography::{
    Audit, CRATES, DEPENDENTS, Dependency, EXCEPTIONS, Graph, Kind, Node, POLICY, Package,
};

/// A package of the fixed graph, in `directory`.
fn package(name: &str, directory: &str, categories: &[&str]) -> Package {
    Package {
        id: name.to_owned(),
        name: name.to_owned(),
        version: "1".to_owned(),
        categories: categories
            .iter()
            .map(|category| (*category).to_owned())
            .collect(),
        links: None,
        directory: directory.to_owned(),
        ..Package::default()
    }
}

/// The fixed graph the tables are judged against: `atomos-x` and the
/// policy, each depending on `openssl`.
fn fixed() -> Graph {
    let edge = |dependent: &str| Node {
        id: dependent.to_owned(),
        dependencies: vec![Dependency {
            package: "openssl".to_owned(),
            name: "openssl".to_owned(),
            kinds: vec![Kind::Normal, Kind::Dev],
        }],
    };
    Graph {
        packages: vec![
            package("atomos-x", "crates/atomos-x", &[]),
            package(POLICY, "crates/atomos-cryptography", &[]),
            package("openssl", "", &["cryptography"]),
        ],
        members: vec!["atomos-x".to_owned(), POLICY.to_owned()],
        nodes: vec![edge("atomos-x"), edge(POLICY)],
    }
}

/// One run: the input in five parts apart by NUL -- the document, the two
/// tables, the exceptions and the Rust file -- each part absent where the
/// input ends first.
fn exercise(data: &[u8]) {
    let mut parts = data.split(|byte| *byte == 0);
    let mut next = || parts.next().unwrap_or_default();
    let document = next();
    let mut graphs = vec![fixed()];
    let read = atomos_ci::deps::metadata::read(document).ok();
    if let Some(graph) = read.and_then(|metadata| {
        atomos_ci::cryptography::graph(&metadata, Path::new("/repository")).ok()
    }) {
        for package in &graph.packages {
            assert!(!package.directory.starts_with('/'), "{package:?}");
        }
        graphs.push(graph);
    }
    let mut tree = Tree::new();
    tree.insert(CRATES, next());
    tree.insert(DEPENDENTS, next());
    tree.insert(EXCEPTIONS, next());
    let source = next();
    tree.insert("crates/atomos-x/src/lib.rs", source);
    tree.insert("crates/atomos-cryptography/src/lib.rs", source);
    let Ok(audit) = Audit::read(&tree, &graphs) else {
        return;
    };
    for place in audit.places() {
        assert!(place.is_empty() || place.ends_with('/'), "{place}");
    }
    for said in audit.findings(&tree) {
        assert!(!said.place.is_empty() && !said.why.is_empty(), "{said}");
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_cryptography_audit: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
