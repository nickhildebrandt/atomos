// SPDX-License-Identifier: Apache-2.0

//! A Wayland protocol's XML, as the generator of the protocols' checked-in
//! code reads it (`atomos_wayland_scanner::read`, roadmap M22.74;
//! CONTRIBUTING.md 7: every parser boundary). What is checked: any text is
//! read or refused, never a panic, a refusal at a line and column within
//! the text; a protocol read is generated, both sides, or refused for a
//! name that refers to nothing or a message whose code no side generates --
//! never code that is no Rust, which would be the generator's fault: each
//! file generated is parsed again, as written; and the tables generated
//! say what the model says, read back from their text and held to
//! `tables::expected` -- the oracle the protocols' crate holds its compiled
//! tables to; as is each side file's typing of the arguments that name an
//! enumeration, held to `attribution::expected`.
//!
//! Checksums: none.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_wayland_scanner::{Error, Side, Source, attribution, generate, read, tables};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let protocol = match read(text, "fuzzed.xml") {
        Ok(protocol) => protocol,
        Err(refused) => {
            assert!(
                refused.at.line() >= 1 && refused.at.offset() <= text.len(),
                "refused outside the text: {refused}"
            );
            return;
        }
    };
    let source = Source {
        module: "fuzzed".to_owned(),
        file: "protocols/fuzzed.xml".to_owned(),
        protocol: protocol.clone(),
        sides: vec![Side::Server, Side::Client],
        interfaces: BTreeMap::new(),
    };
    match generate(&[source]) {
        Ok(tree) => {
            // Each file parsed once, here, and its syntax tree read back
            // by the side files' typing below.
            let mut parsed = BTreeMap::new();
            for (path, text) in &tree {
                match syn::parse_file(text) {
                    Ok(file) => {
                        parsed.insert(path.as_path(), file);
                    }
                    Err(error) => panic!("{} is no Rust: {error}", path.display()),
                }
            }
            let Some(text) = tree.get(Path::new("fuzzed/interfaces.rs")) else {
                panic!("no tables generated");
            };
            match tables::generated(text) {
                Ok(read) => assert_eq!(read, tables::expected(&protocol), "the tables"),
                Err(error) => panic!("the tables are not read back: {error}"),
            }
            for (side, word) in [(Side::Server, "server"), (Side::Client, "client")] {
                for interface in &protocol.interfaces {
                    let path = format!("fuzzed/{word}/{}.rs", interface.name);
                    let Some(file) = parsed.get(Path::new(&path)) else {
                        panic!("{path} not generated");
                    };
                    match attribution::generated_in(file, &interface.name) {
                        Ok(read) => {
                            assert_eq!(read, attribution::expected(interface, side), "{path}");
                        }
                        Err(error) => panic!("{path} is not read back: {error}"),
                    }
                }
            }
        }
        Err(
            Error::Unresolved { .. }
            | Error::Defined { .. }
            | Error::Ungenerated { .. }
            | Error::Unlisted { .. }
            | Error::Untyped { .. },
        ) => {}
        Err(error @ Error::Unformatted { .. }) => panic!("generated no Rust: {error}"),
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
