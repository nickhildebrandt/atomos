// SPDX-License-Identifier: Apache-2.0

//! A Wayland protocol's XML, as the generator of the protocols' checked-in
//! code reads it (`atomos_wayland_scanner::read`, roadmap M22.74;
//! CONTRIBUTING.md 7: every parser boundary). What is checked: any text is
//! read or refused, never a panic, a refusal at a byte within the text; a
//! protocol read is generated, both sides, or refused for a name that
//! refers to nothing -- never code that is no Rust, which would be the
//! generator's fault: each file generated is parsed again, as written.
//!
//! Checksums: none.

use atomos_wayland_scanner::{Error, Side, Source, generate, read};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let protocol = match read(text) {
        Ok(protocol) => protocol,
        Err(refused) => {
            assert!(
                usize::try_from(refused.offset).is_ok_and(|at| at <= text.len()),
                "refused past the text's end: {refused}"
            );
            return;
        }
    };
    let source = Source {
        module: "fuzzed".to_owned(),
        file: "protocols/fuzzed.xml".to_owned(),
        protocol,
        sides: vec![Side::Server, Side::Client],
    };
    match generate(&[source]) {
        Ok(tree) => {
            assert!(!tree.is_empty(), "nothing generated");
            for (path, text) in &tree {
                if let Err(error) = syn::parse_file(text) {
                    panic!("{} is no Rust: {error}", path.display());
                }
            }
        }
        Err(Error::Unresolved { .. } | Error::Defined { .. } | Error::Ungenerated { .. }) => {}
        Err(error @ Error::Unformatted { .. }) => panic!("generated no Rust: {error}"),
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
        eprintln!("read_wayland_protocol: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
