// SPDX-License-Identifier: Apache-2.0

//! C-GENERATED-3 (roadmap M22.701): the code of a
//! protocol generated from a CDDL schema is what its schema generates, byte
//! for byte, before anything is built.
//!
//! The browser's seam protocol is one schema, `protocol.cddl`, and two
//! codecs generated from it: the Rust module the surface reads the engine
//! with and the C++ the engine host speaks from Chromium's tree. A schema
//! changed without its code, or code changed without its schema, would let
//! the two ends disagree about a message while each still builds; stage
//! 2's `cargo xtask validate generated` would find it, after the build. This
//! rule finds it in the lint stage, which builds nothing of the product:
//! the generator, `atomos-cddl`, is pure, and the rule runs it on the
//! schema the tree holds for each protocol of `atomos_cddl::protocols::ALL`
//! and compares each file it writes with the tree's, naming the first line
//! that differs. The schema must be there and be read: a tree without it
//! is a finding, never a pass (D8).

use atomos_cddl::protocols::{ALL, Protocol, WEB};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-GENERATED-3";

/// What the rule reads: each protocol's schema and the directories its
/// code is generated into. [`ALL`] holds the browser's protocol alone; a
/// test holds every protocol's places to be here.
const PLACES: &[&str] = &[WEB.options.schema, WEB.rust, WEB.cpp];

/// A small schema at the browser's protocol's place, for the cases: two
/// messages a side, a record of each secret the browser's protocol names,
/// and the rules it names public. The tree's own schema is the lint
/// stage's to hold.
const SCHEMA: &str = concat!(
    "; What the surface says.\ncommand = hello / bye\n\n",
    "; What the engine host says.\nevent = hi / farewell\n\n",
    "; A greeting.\nhello = [0]\n\n; A leave-taking.\nbye = [1]\n\n",
    "; A greeting's answer.\nhi = [0]\n\n; A leave-taking's answer.\n",
    "farewell = [1]\n\n",
    "; A PIN.\npin = tstr .size (4..63)\n\n; A password.\npassword = tstr .size (0..9)\n\n",
    "; A value filled.\nfilled-value = tstr .size (0..9)\n\n",
    "; A login.\nlogin = [password: password, pin: pin]\n\n",
    "; A field's value.\nfield-value = [field: 0..9, value: filled-value]\n\n",
    "; A digest.\ndigest = bstr .size 2\n\n; A version.\nengine-version = tstr .size (1..9)\n",
);

/// The schema with a comment added, which its digest takes in.
const SCHEMA_CHANGED: &str = concat!(
    "; What the surface says.\ncommand = hello / bye\n\n",
    "; What the engine host says.\nevent = hi / farewell\n\n",
    "; A greeting.\nhello = [0]\n\n; A leave-taking.\nbye = [1]\n\n",
    "; A greeting's answer.\nhi = [0]\n\n; A leave-taking's answer.\n",
    "farewell = [1]\n\n",
    "; A PIN.\npin = tstr .size (4..63)\n\n; A password.\npassword = tstr .size (0..9)\n\n",
    "; A value filled.\nfilled-value = tstr .size (0..9)\n\n",
    "; A login.\nlogin = [password: password, pin: pin]\n\n",
    "; A field's value.\nfield-value = [field: 0..9, value: filled-value]\n\n",
    "; A digest.\ndigest = bstr .size 2\n\n; A version.\nengine-version = tstr .size (1..9)\n",
    "\n; A comment added, which the digest takes in.\n"
);

/// The schema at the browser's protocol's place and every file the
/// generator makes of it, as approved (`tests/golden/generated-protocols/`,
/// held to the generator by this module's tests): the rule's passing case,
/// and the protocol a test's repository holds, so that the rule reads its
/// files there and passes them.
pub const PROTOCOL: [(&str, &str); 10] = [
    (WEB.options.schema, SCHEMA),
    (
        "crates/atomos-web-protocol/src/generated/mod.rs",
        include_str!("../tests/golden/generated-protocols/mod.rs"),
    ),
    (
        "crates/atomos-web-protocol/src/generated/codec/mod.rs",
        include_str!("../tests/golden/generated-protocols/codec/mod.rs"),
    ),
    (
        "crates/atomos-web-protocol/src/generated/codec/command.rs",
        include_str!("../tests/golden/generated-protocols/codec/command.rs"),
    ),
    (
        "crates/atomos-web-protocol/src/generated/codec/event.rs",
        include_str!("../tests/golden/generated-protocols/codec/event.rs"),
    ),
    (
        "crates/atomos-web-protocol/src/generated/codec/others.rs",
        include_str!("../tests/golden/generated-protocols/codec/others.rs"),
    ),
    (
        "crates/atomos-web-protocol/src/generated/tests.rs",
        include_str!("../tests/golden/generated-protocols/tests.rs"),
    ),
    (
        "engine/web/protocol/protocol.h",
        include_str!("../tests/golden/generated-protocols/protocol.h"),
    ),
    (
        "engine/web/protocol/protocol.cc",
        include_str!("../tests/golden/generated-protocols/protocol.cc"),
    ),
    (
        "engine/web/protocol/protocol_unittest.cc",
        include_str!("../tests/golden/generated-protocols/protocol_unittest.cc"),
    ),
];

/// The protocol, its schema changed without its code.
const CHANGED: [(&str, &str); 10] = {
    let mut changed = PROTOCOL;
    changed[0] = (WEB.options.schema, SCHEMA_CHANGED);
    changed
};

/// The protocol, the codecs of its commands edited by hand.
const EDITED: [(&str, &str); 10] = {
    let mut edited = PROTOCOL;
    edited[3] = (
        "crates/atomos-web-protocol/src/generated/codec/command.rs",
        concat!(
            include_str!("../tests/golden/generated-protocols/codec/command.rs"),
            "// Written by hand.\n"
        ),
    );
    edited
};

/// The protocol without its C++ source.
const MISSING: [(&str, &str); 9] = [
    PROTOCOL[0],
    PROTOCOL[1],
    PROTOCOL[2],
    PROTOCOL[3],
    PROTOCOL[4],
    PROTOCOL[5],
    PROTOCOL[6],
    PROTOCOL[7],
    PROTOCOL[9],
];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the code of a protocol generated from a CDDL schema is what its schema generates, \
            byte for byte, and the schema is there",
    verifies: &[],
    // Positive (decision 0279): the files are matched to what the one
    // generator makes of the schema, the oracle the code is generated by.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a schema changed without its code",
            files: &CHANGED,
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-web-protocol/src/generated/mod.rs",
                    line: 15,
                    says: "is not what crates/atomos-web-protocol/protocol.cddl generates from this line on: run cargo xtask build generated web-protocol",
                },
                Expected {
                    path: "engine/web/protocol/protocol.h",
                    line: 25,
                    says: "is not what crates/atomos-web-protocol/protocol.cddl generates from this line on: run cargo xtask build generated web-protocol",
                },
            ]),
        },
        Breaker {
            name: "a generated file edited by hand",
            files: &EDITED,
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-web-protocol/src/generated/codec/command.rs",
                line: 69,
                says: "is not what crates/atomos-web-protocol/protocol.cddl generates from this line on: run cargo xtask build generated web-protocol",
            }]),
        },
        Breaker {
            name: "a generated file missing",
            files: &MISSING,
            links: &[],
            expects: Cases::of(&[Expected {
                path: "engine/web/protocol/protocol.cc",
                line: 0,
                says: "is not there, and crates/atomos-web-protocol/protocol.cddl generates it: run cargo xtask build generated web-protocol",
            }]),
        },
        Breaker {
            name: "no schema",
            files: &[PROTOCOL[1]],
            links: &[],
            expects: Cases::of(&[Expected {
                path: WEB.options.schema,
                line: 0,
                says: "holds no schema, and web-protocol's code is generated from it",
            }]),
        },
        Breaker {
            name: "a schema the generator refuses",
            files: &[(WEB.options.schema, "command = %\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: WEB.options.schema,
                line: 0,
                says: "is no schema the generator takes: the schema is not read: the character '%', which begins no token of CDDL at line 1, column 11",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "a protocol at the browser's protocol's place, its code generated from its schema",
        files: &PROTOCOL,
        links: &[],
    }]),
};

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    ALL.iter()
        .flat_map(|protocol| checked(tree, protocol))
        .collect()
}

/// A finding of the rule at `path`, its `line` (0 for the whole file).
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// Every place in `tree` where `protocol`'s code is not what its schema
/// generates.
fn checked(tree: &Tree, protocol: &Protocol) -> Vec<Finding> {
    let schema = protocol.options.schema;
    let remedy = format!("run cargo xtask build generated {}", protocol.name);
    let Some(bytes) = tree.file(schema) else {
        return vec![finding(
            schema,
            0,
            format!(
                "holds no schema, and {}'s code is generated from it: write it there, or point \
                 atomos-cddl's protocols at where it went",
                protocol.name
            ),
        )];
    };
    // A byte that is no UTF-8 is read as U+FFFD, which no token of CDDL
    // begins with: the generator refuses it where it stands.
    let text = String::from_utf8_lossy(bytes);
    let files = match protocol.files(&text) {
        Ok(files) => files,
        Err(refused) => {
            return vec![finding(
                schema,
                0,
                format!(
                    "is no schema the generator takes: {}",
                    atomos_error::said(&refused)
                ),
            )];
        }
    };
    let mut findings = Vec::new();
    for (path, code) in files {
        match tree.file(&path) {
            None => findings.push(finding(
                &path,
                0,
                format!("is not there, and {schema} generates it: {remedy}"),
            )),
            Some(held) if held != code.as_bytes() => findings.push(finding(
                &path,
                first_difference(held, code.as_bytes()),
                format!("is not what {schema} generates from this line on: {remedy}"),
            )),
            Some(_) => {}
        }
    }
    findings
}

/// The line, from 1, on which `held` and `made` first differ.
fn first_difference(held: &[u8], made: &[u8]) -> usize {
    let same = held
        .iter()
        .zip(made)
        .take_while(|(one, other)| one == other)
        .count();
    held[..same].split(|byte| *byte == b'\n').count()
}

#[cfg(test)]
mod tests {
    use atomos_cddl::protocols::{ALL, WEB};

    use super::{PLACES, RULE, check, first_difference};

    /// A finding as the tests compare it: its file, line and message.
    type Found = (String, usize, String);

    /// Verifies: REQ-WEBPROTOCOL-11. Technique: partition. Oracle: specification.
    /// Each breaker is found for what it breaks, at the file and line where
    /// it breaks it, and the passer, the tree's own protocol, passes.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_where_it_breaks_it() {
        let remedy = "run cargo xtask build generated web-protocol";
        let stale = |path: &str, line: usize| {
            (
                path.to_owned(),
                line,
                format!(
                    "is not what crates/atomos-web-protocol/protocol.cddl generates from this \
                     line on: {remedy}"
                ),
            )
        };
        let schema = "crates/atomos-web-protocol/protocol.cddl".to_owned();
        let codec_lines = super::PROTOCOL[3].1.lines().count();
        let digest_line = |text: &str| {
            1 + text
                .lines()
                .position(|line| line.contains("0x"))
                .expect("the digest's first line")
        };
        let expected: Vec<(&str, Vec<Found>)> = vec![
            (
                "a schema changed without its code",
                vec![
                    stale(
                        "crates/atomos-web-protocol/src/generated/mod.rs",
                        digest_line(super::PROTOCOL[1].1),
                    ),
                    stale(
                        "engine/web/protocol/protocol.h",
                        digest_line(super::PROTOCOL[7].1),
                    ),
                ],
            ),
            (
                "a generated file edited by hand",
                vec![stale(
                    "crates/atomos-web-protocol/src/generated/codec/command.rs",
                    codec_lines + 1,
                )],
            ),
            (
                "a generated file missing",
                vec![(
                    "engine/web/protocol/protocol.cc".to_owned(),
                    0,
                    format!(
                        "is not there, and crates/atomos-web-protocol/protocol.cddl generates \
                         it: {remedy}"
                    ),
                )],
            ),
            (
                "no schema",
                vec![(
                    schema.clone(),
                    0,
                    "holds no schema, and web-protocol's code is generated from it: write it \
                     there, or point atomos-cddl's protocols at where it went"
                        .to_owned(),
                )],
            ),
            (
                "a schema the generator refuses",
                vec![(
                    schema,
                    0,
                    "is no schema the generator takes: the schema is not read: the character \
                     '%', which begins no token of CDDL at line 1, column 11"
                        .to_owned(),
                )],
            ),
        ];
        assert_eq!(expected.len(), RULE.breakers.all().len());
        for (name, findings) in &expected {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == *name)
                .expect("a breaker of the name");
            let mut found: Vec<Found> = check(&breaker.tree())
                .into_iter()
                .inspect(|finding| assert_eq!(finding.column, 0))
                .map(|finding| (finding.path, finding.line, finding.message))
                .collect();
            found.sort();
            assert_eq!(found, *findings, "{name}");
        }
        for passer in RULE.passers.all() {
            assert_eq!(check(&passer.tree()), [], "{}", passer.name);
        }
    }

    /// Verifies: REQ-WEBPROTOCOL-11. Technique: partition. Oracle: approved.
    /// The cases' files are what the generator makes of their schema, as
    /// approved: a change of the generator shows here, and the breakers
    /// break nothing but what they name.
    #[test]
    fn the_cases_are_what_the_generator_makes_of_their_schema() {
        let files = WEB.files(super::SCHEMA).expect("generated");
        let places: Vec<&str> = super::PROTOCOL[1..].iter().map(|(path, _)| *path).collect();
        let made: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(made, places);
        for (path, code) in &files {
            let name = path
                .strip_prefix(&format!("{}/", WEB.rust))
                .or_else(|| path.strip_prefix(&format!("{}/", WEB.cpp)))
                .expect("a file of the protocol's places");
            atomos_testkit::golden::held(
                format!(
                    "{}/tests/golden/generated-protocols/{name}",
                    env!("CARGO_MANIFEST_DIR")
                ),
                code,
            );
        }
    }

    /// Verifies: REQ-WEBPROTOCOL-11. Technique: boundary. Oracle: specification.
    /// The line named is the one the first differing byte is on: the first
    /// line, a line after a line feed, and past the end of the shorter.
    #[test]
    fn the_line_named_is_the_first_that_differs() {
        assert_eq!(first_difference(b"a\nb\n", b"x\nb\n"), 1);
        assert_eq!(first_difference(b"a\nb\n", b"a\nc\n"), 2);
        assert_eq!(first_difference(b"a\n", b"a\nb\n"), 2);
        assert_eq!(first_difference(b"", b"a"), 1);
    }

    /// Verifies: REQ-WEBPROTOCOL-11. Technique: exhaustive. Oracle: specification.
    /// The places the rule reads hold every protocol's schema and the
    /// directories its code is written into.
    #[test]
    fn the_places_read_hold_every_protocol() {
        for protocol in ALL {
            for place in [protocol.options.schema, protocol.rust, protocol.cpp] {
                assert!(PLACES.contains(&place), "{place}");
            }
        }
    }
}
