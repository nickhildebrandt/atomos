// SPDX-License-Identifier: Apache-2.0

//! A package's polkit actions' file (decision 0297 point 4), as the build
//! reads it when it compiles the authority's table: polkit's DTD, its
//! document type declared with no internal subset. Input from
//! the packages an image installs: build-time, still fuzzed. What reads
//! compiles into a table whose JSON reads back as itself.

use atomos_authority_model::policy::read;
use atomos_authority_model::table::{self, Sources, compile};

/// One run: read the input as an actions' file, and compile it.
fn exercise(data: &[u8]) {
    if read(data).is_err() {
        return;
    }
    let compiled = compile(&Sources {
        policies: &[("input.policy", data)],
        scripts: &[],
        passwd: "root:x:0:0:root:/root:/bin/sh\n",
        group: "root:x:0:\n",
        administrators: &[],
        unprompted: &[],
        persons: &[],
        groups: &[],
        ordinary: &[],
    });
    // An owner the image has no account of, or an action a person could be
    // granted that no row classifies, are the refusals left.
    if let Ok(compiled) = compiled {
        let written = compiled.json().expect("a table compiled is written");
        assert_eq!(
            table::read(written.as_bytes()).expect("a table written reads"),
            compiled
        );
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_authority_policy: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
