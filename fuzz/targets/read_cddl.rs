// SPDX-License-Identifier: Apache-2.0

//! A CDDL schema (RFC 8610) as the generator of the protocols' codecs reads
//! it (`atomos_cddl::generate`, roadmap M22.701; CONTRIBUTING.md 7:
//! every parser boundary). What is checked: any text is read or refused,
//! never a panic, a refusal at a line and column within the text; a schema
//! read is generated or refused by the model; what is generated is the same
//! for the same text, each Rust file parses as Rust -- code that does not
//! would be the generator's fault --, and every file is ASCII.
//!
//! Verifies: REQ-WEBPROTOCOL-1, REQ-WEBPROTOCOL-2, REQ-WEBPROTOCOL-3. Technique: fuzz. Oracle: invariant.
//!
//! Its seeds are the browser's seam protocol's schema, the schema of every
//! shape the golden test generates, and schemas at the reader's bound on
//! nesting and the model's on names resolved through aliases and records.
//!
//! Checksums: none.

use atomos_cddl::reader::read;
use atomos_cddl::{Error, Options, generate};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let options = Options {
        schema: "fuzzed.cddl",
        descriptors: &["descriptor"],
        most_message: 1 << 16,
        roots: &[],
        withheld: &[],
    };
    // The reader alone, and the generator, which reads the text by it
    // first: refused by one where it is by the other.
    let read_alone = read(text);
    let generated = generate(text, &options);
    assert_eq!(
        read_alone.is_err(),
        matches!(generated, Err(Error::Refused(_))),
        "the reader and the generator disagree about reading the text"
    );
    let output = match generated {
        Ok(output) => output,
        Err(Error::Refused(refused)) => {
            assert!(
                refused.at.line() >= 1 && refused.at.offset() <= text.len(),
                "refused outside the text: {refused}"
            );
            return;
        }
        Err(Error::Unmodelled(unmodelled)) => {
            assert!(
                unmodelled.at.offset() <= text.len(),
                "a gap outside the text: {unmodelled}"
            );
            return;
        }
        Err(error @ (Error::Root(_) | Error::Reserved(_))) => panic!("no root was named: {error}"),
        Err(error @ (Error::Unrecorded(_) | Error::Unwithheld { .. })) => {
            panic!("no record was named as carrying a secret: {error}")
        }
    };
    assert_eq!(
        generate(text, &options).ok(),
        Some(output.clone()),
        "generated twice"
    );
    for (path, code) in output.rust.iter().chain(&output.cpp) {
        assert!(code.is_ascii(), "{path} is not ASCII");
    }
    for (path, code) in &output.rust {
        if let Err(error) = syn::parse_file(code) {
            panic!("{path} is no Rust: {error}");
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
