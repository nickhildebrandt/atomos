// SPDX-License-Identifier: Apache-2.0

//! [`REVOCATION`], C-CRYPTO-4: every program that passes a revocation
//! judgement along makes the machine's revocation source itself, and no
//! product's code names a reason a chain is not judged (decision 0415 item
//! 5, as turned 2026-12-30; REQ-REVOCATION-30).
//!
//! `atomos-cryptography`'s check of revocation asks a source through its
//! own trait, and every verifying constructor takes how its peers' chains
//! are judged: `Checked::By` a source, or `Checked::Not` for a reason of
//! the closed list `Unchecked`. The source is made once in a program's
//! main (`atomos_revocation::machine::Machine::open`, or `open_in_loop`
//! for a program with a loop of its own) and handed down. So the rule
//! reads, of every member of the workspace:
//!
//! - **whether it passes a judgement along**: its product's Rust names
//!   `Checked` through the path of the check's module, `revocation::` --
//!   `revocation::Checked`, or a group under `revocation::` that holds it
//!   at any depth (`revocation::{Checked, Unchecked}`);
//! - **whether it makes the source**: its product's Rust names
//!   `Machine::open` or `Machine::open_in_loop` -- called, or handed on as
//!   a function -- and its build links `atomos-revocation`, the crate the
//!   source is of;
//! - **whether it names a reason**: `Unchecked` through the same path,
//!   anywhere in its product's Rust.
//!
//! A program -- a member with a binary target: `src/main.rs`, a file of
//! `src/bin/`, or a `[[bin]]` of its manifest -- whose own package passes a
//! judgement along, in its library or its binaries, is a finding where it
//! makes no source, named with the first of its files that names
//! `Checked`. A crate its build links is not asked: a program cannot hand
//! a verifying constructor anything without naming `Checked` itself, and
//! one that links a library which names it, for what of the library
//! verifies no peer (`atomos-setup`, linking `atomos-update` for its
//! `machine` alone), has nothing to judge. A product's code that
//! names `Unchecked` is a finding where it does, but in
//! `atomos-cryptography`, which defines the list: its reasons are a test's
//! world's. A crate of the domain `test` (`[package.metadata.atomos]
//! domain = "test"`: the test kit, the test daemon, the simulators) stands
//! up such a world as its product, and is held to neither. An absence held
//! because it is the security property itself (class S, decision 0279): a
//! program without a source refuses no revoked certificate, and nothing it
//! holds says so.
//!
//! The product's Rust is a crate's code outside its tests, as the one
//! reading of test code says ([`TestCode`]): no file under `tests/`,
//! `benches/` or `examples/`, no file a test's `cfg` takes in, and no item
//! under `#[test]` or a test's `cfg` within a product's file. It is read as
//! tokens, a macro's body too, comments and literals not. A Rust file that
//! names `revocation` or `Machine` and that no lexer reads is a finding
//! (fail closed).
//!
//! What the rule cannot see, said: a program that calls a library's helper
//! which returns a `Checked` -- the program names none, and the rule does
//! not hold it; a source a library makes on the program's behalf -- the
//! rule asks the program's own package, so such a program is a finding,
//! and the source belongs in its main; `Checked`
//! named through a glob (`tls::revocation::*`) or under another name
//! (`revocation as r`), which no crate of the workspace writes and the
//! review of the import's line sees; and a type of another crate named
//! `Machine` with an `open`, which a crate that links `atomos-revocation`
//! does not have beside it. `fuzz/` is no program of the workspace: its
//! targets are the fuzzer's.

use std::collections::BTreeMap;

use crate::flat::{Delimiter, Span, Stream, Token};
use crate::syntax::{self, is_test_attribute};
use crate::test_code::{CRATES, TestCode};
use crate::unsafety::{attribute, is_separator, streams};
use crate::workspace::{self, Member};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// C-CRYPTO-4's id.
const ID: &str = "C-CRYPTO-4";

/// The root manifest.
const ROOT: &str = "Cargo.toml";

/// The crate that defines the closed list of reasons, `Unchecked`.
const LISTING: &str = "atomos-cryptography";

/// The crate the machine's source is of.
const SOURCE: &str = "atomos-revocation";

/// The domain of a crate whose product is a test's world.
const TEST_DOMAIN: &str = "test";

/// The module of the check, by whose path the judgement is named.
const MODULE: &str = "revocation";

/// What a product's Rust of one crate says of the judgement.
#[derive(Debug, Default)]
struct Spoken {
    /// Whether it names `Checked` through the check's module.
    passes: bool,
    /// The first of its files that does.
    passed_in: Option<String>,
    /// Whether it names `Machine::open` or `Machine::open_in_loop`.
    opens: bool,
    /// Where it names `Unchecked` through the check's module.
    unchecked: Vec<Span>,
}

/// Whether `token` is the identifier `word`.
fn is(token: Option<&Token<'_>>, word: &str) -> bool {
    matches!(token, Some(Token::Ident(ident)) if ident == word)
}

/// What `stream` names after the check's module at `at` (`revocation`
/// then `::`): the item itself, or every word of a group under it at any
/// depth -- `Checked`, `Unchecked` -- added to `spoken`.
fn after_module(stream: &[Token<'_>], at: usize, spoken: &mut Spoken) {
    let mut said = |token: &Token<'_>| {
        if is(Some(token), "Checked") {
            spoken.passes = true;
        } else if is(Some(token), "Unchecked") {
            spoken.unchecked.push(token.span());
        }
    };
    match stream.get(at) {
        Some(Token::Group(group)) if group.delimiter() == Delimiter::Brace => {
            for tokens in streams(group.stream()) {
                tokens.iter().for_each(&mut said);
            }
        }
        Some(token) => said(token),
        None => {}
    }
}

/// What the tokens of one product's file, `tokens`, say of the judgement,
/// added to `spoken`: outside the items a test's `cfg` or `#[test]` makes
/// a test's, and the modules a test's inner `cfg` does, at any depth.
fn spoken_in(tokens: Stream<'_>, spoken: &mut Spoken) {
    let mut open: Vec<(Vec<Token<'_>>, bool)> = vec![(tokens.into_iter().collect(), false)];
    while let Some((stream, mut tested)) = open.pop() {
        // Whether the item to come is a test's, by the run of attributes
        // before it.
        let mut testing = false;
        let mut at = 0;
        while at < stream.len() {
            if attribute(&stream, at).is_some() {
                let mut run = Vec::new();
                while let Some((inner, body)) = attribute(&stream, at) {
                    run.push((inner, is_test_attribute(&body)));
                    at += if inner { 3 } else { 2 };
                }
                let test = run.iter().any(|(_, test)| *test);
                if run.iter().any(|(inner, _)| *inner) {
                    tested |= test;
                } else {
                    testing = test;
                }
                continue;
            }
            let token = &stream[at];
            if !(tested || testing) {
                if is(Some(token), MODULE) && is_separator(&stream, at + 1) {
                    after_module(&stream, at + 3, spoken);
                } else if is(Some(token), "Machine")
                    && is_separator(&stream, at + 1)
                    && (is(stream.get(at + 3), "open") || is(stream.get(at + 3), "open_in_loop"))
                {
                    spoken.opens = true;
                }
            }
            match token {
                Token::Group(group) => {
                    open.push((group.stream().into_iter().collect(), tested || testing));
                    if group.delimiter() == Delimiter::Brace {
                        testing = false;
                    }
                }
                Token::Punct(punct) if punct.as_char() == ';' => testing = false,
                Token::Punct(_) | Token::Ident(_) | Token::Literal(_) => {}
            }
            at += 1;
        }
    }
}

/// Whether `member` is of the domain whose product is a test's world.
fn is_test_world(member: &Member) -> bool {
    member
        .metadata()
        .and_then(|metadata| metadata.get("domain"))
        .and_then(toml::Value::as_str)
        == Some(TEST_DOMAIN)
}

/// Whether `member` has a binary target in `tree`: `src/main.rs`, a Rust
/// file of `src/bin/`, or a `[[bin]]` of its manifest.
fn is_program(tree: &Tree, member: &Member) -> bool {
    let directory = &member.directory;
    let bin = format!("{directory}/src/bin/");
    tree.file(&format!("{directory}/src/main.rs")).is_some()
        || tree
            .under(&[bin.as_str()])
            .any(|(path, _)| syntax::is_rust(path))
        || member.declares_binaries()
}

/// C-CRYPTO-4: every program that passes a revocation judgement along
/// makes the machine's source, and no product's code names a reason.
fn sourced(tree: &Tree) -> Vec<Finding> {
    held(tree).0
}

/// What [`sourced`] finds, and every program it held: each that passes a
/// judgement along, by name.
fn held(tree: &Tree) -> (Vec<Finding>, Vec<String>) {
    let workspace = workspace::read(tree);
    let mut judging = Vec::new();
    if !workspace.has_root() {
        // No workspace, no program to hold.
        return (Vec::new(), judging);
    }
    let code = TestCode::of(tree);
    let mut found = Vec::new();
    let mut spoken: BTreeMap<&str, Spoken> = BTreeMap::new();
    for (path, bytes) in tree.under(&[CRATES]) {
        if !syntax::is_rust(path)
            || !code.is_product(path)
            || !(syntax::holds(bytes, MODULE.as_bytes()) || syntax::holds(bytes, b"Machine"))
        {
            continue;
        }
        let Some(member) = workspace.holding(path) else {
            continue;
        };
        if is_test_world(member) {
            continue;
        }
        match syntax::lexed(path, bytes, ID) {
            Ok((_, tokens)) => {
                let said = spoken.entry(member.name.as_str()).or_default();
                let before = said.unchecked.len();
                spoken_in(tokens.stream(), said);
                if said.passes && said.passed_in.is_none() {
                    said.passed_in = Some(path.to_owned());
                }
                if member.name != LISTING {
                    found.extend(said.unchecked.iter().skip(before).map(|span| {
                        let (line, column) = syntax::place(*span);
                        Finding {
                            path: path.to_owned(),
                            line,
                            column,
                            rule: ID,
                            message: format!(
                                "names Unchecked, the closed list's reason a peer's chain is not \
                                 judged, in {}'s product: its reasons are a world's a test \
                                 stands up itself; hand the program's revocation source, \
                                 Checked::By, made once in its main (decision 0415 item 5)",
                                member.name
                            ),
                        }
                    }));
                }
            }
            Err(unread) => found.push(unread),
        }
    }
    for program in &workspace.members {
        if is_test_world(program) || !is_program(tree, program) {
            continue;
        }
        let Some(said) = spoken.get(program.name.as_str()) else {
            continue;
        };
        let Some(passed_in) = &said.passed_in else {
            continue;
        };
        judging.push(program.name.clone());
        let opens = said.opens
            && workspace
                .edges(program)
                .iter()
                .any(|(_, linked)| linked.name == SOURCE);
        if !opens {
            found.push(Finding {
                path: program.path(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "the program {} passes a revocation judgement along ({passed_in} names \
                     Checked) and makes no revocation source: make it once in its main, \
                     atomos_revocation::machine::Machine::open or open_in_loop, linking \
                     {SOURCE}, and hand Checked::By it to every client and server (decision \
                     0415 item 5)",
                    program.name
                ),
            });
        }
    }
    (found, judging)
}

/// A workspace of every crate under `crates/`.
const WORKSPACE: (&str, &str) = (ROOT, "[workspace]\nmembers = [\"crates/*\"]\n");

/// A library that passes a judgement along: its constructor takes one.
const PASSING_LIBRARY: (&str, &str) = (
    "crates/atomos-fetch/Cargo.toml",
    "[package]\nname = \"atomos-fetch\"\n",
);

/// The library's code.
const PASSING_LIBRARY_S_CODE: (&str, &str) = (
    "crates/atomos-fetch/src/lib.rs",
    "use atomos_cryptography::tls::revocation::Checked;\npub fn run(checked: Checked) {}\n",
);

/// The source's crate.
const THE_SOURCE: (&str, &str) = (
    "crates/atomos-revocation/Cargo.toml",
    "[package]\nname = \"atomos-revocation\"\n",
);

/// The source's code, which names the judgement as its answer.
const THE_SOURCE_S_CODE: (&str, &str) = (
    "crates/atomos-revocation/src/machine.rs",
    "use atomos_cryptography::tls::revocation::{Checked, Revocation};\npub struct Machine;\nimpl Machine { pub fn open() {} }\n",
);

/// A program that links the library alone.
const UNSOURCED_PROGRAM: (&str, &str) = (
    "crates/atomos-feeds/Cargo.toml",
    "[package]\nname = \"atomos-feeds\"\n\n[dependencies]\natomos-fetch = { path = \"../atomos-fetch\" }\n",
);

/// A program that links the library and the source's crate.
const SOURCED_PROGRAM: (&str, &str) = (
    "crates/atomos-feeds/Cargo.toml",
    "[package]\nname = \"atomos-feeds\"\n\n[dependencies]\natomos-fetch = { path = \"../atomos-fetch\" }\natomos-revocation = { path = \"../atomos-revocation\" }\n",
);

/// The C-CRYPTO-4 rule.
pub(crate) const REVOCATION: Rule = Rule {
    id: ID,
    statement: "every program whose own package names the revocation judgement, Checked, makes the machine's revocation source in its own code, and no product's code but atomos-cryptography's names Unchecked (decision 0415 item 5)",
    verifies: &[],
    // The absence is the security property itself: a program without a
    // source refuses no revoked certificate (decision 0279, class S).
    class: Class::Security,
    set: Set::Deps,
    // A program's finding rests on all of its package's files and on its
    // manifest's links: matched to the tree.
    reach: Reach::Tree,
    places: &[ROOT, "crates/"],
    reads: Reads::Tokens,
    check: sourced,
    breakers: Cases::of(&[
        Breaker {
            name: "a program passing a judgement in its main, without a source",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                PASSING_LIBRARY_S_CODE,
                UNSOURCED_PROGRAM,
                (
                    "crates/atomos-feeds/src/main.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\nfn main() { let _ = atomos_fetch::run; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/Cargo.toml",
                line: 0,
                says: "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/main.rs names Checked) and makes no revocation source",
            }]),
        },
        Breaker {
            name: "a program whose library passes one, without a source",
            files: &[
                WORKSPACE,
                UNSOURCED_PROGRAM,
                (
                    "crates/atomos-feeds/src/fetch.rs",
                    "pub fn client(checked: atomos_cryptography::tls::revocation::Checked) {}\n",
                ),
                ("crates/atomos-feeds/src/main.rs", "fn main() {}\n"),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/Cargo.toml",
                line: 0,
                says: "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/fetch.rs names Checked) and makes no revocation source",
            }]),
        },
        Breaker {
            name: "a program passing one in a group of its own, without a source",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-dyndns/Cargo.toml",
                    "[package]\nname = \"atomos-dyndns\"\n\n[[bin]]\nname = \"atomos-dyndns\"\npath = \"src/run.rs\"\n",
                ),
                (
                    "crates/atomos-dyndns/src/run.rs",
                    "use atomos_cryptography::tls::{Client, revocation::{self, Checked}};\nfn main() {}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-dyndns/Cargo.toml",
                line: 0,
                says: "the program atomos-dyndns passes a revocation judgement along (crates/atomos-dyndns/src/run.rs names Checked) and makes no revocation source",
            }]),
        },
        Breaker {
            name: "a program naming Unchecked in its product",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-node/Cargo.toml",
                    "[package]\nname = \"atomos-node\"\n",
                ),
                (
                    "crates/atomos-node/src/cluster.rs",
                    "use atomos_cryptography::tls::revocation;\npub fn client() { let _ = revocation::Unchecked::TestAuthority; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-node/src/cluster.rs",
                line: 2,
                says: "names Unchecked, the closed list's reason a peer's chain is not judged, in atomos-node's product",
            }]),
        },
        Breaker {
            name: "a source made only under a test's cfg",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                PASSING_LIBRARY_S_CODE,
                THE_SOURCE,
                THE_SOURCE_S_CODE,
                SOURCED_PROGRAM,
                (
                    "crates/atomos-feeds/src/main.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\nfn main() {}\n\n#[cfg(test)]\nmod tests {\n    fn source() { let _ = atomos_revocation::machine::Machine::open(); }\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/Cargo.toml",
                line: 0,
                says: "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/main.rs names Checked) and makes no revocation source",
            }]),
        },
        Breaker {
            name: "a source of a crate the program does not link",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                PASSING_LIBRARY_S_CODE,
                UNSOURCED_PROGRAM,
                (
                    "crates/atomos-feeds/src/bin/feeds.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\nuse machines::Machine;\nfn main() { let _ = Machine::open(); }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-feeds/Cargo.toml",
                line: 0,
                says: "the program atomos-feeds passes a revocation judgement along (crates/atomos-feeds/src/bin/feeds.rs names Checked) and makes no revocation source",
            }]),
        },
        Breaker {
            name: "a Rust file no lexer reads",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                (
                    "crates/atomos-fetch/src/lib.rs",
                    "use revocation::Checked; fn f() { \"open }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-fetch/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a program linking a library that names Checked, naming none itself",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                PASSING_LIBRARY_S_CODE,
                (
                    "crates/atomos-setup/Cargo.toml",
                    "[package]\nname = \"atomos-setup\"\n\n[dependencies]\natomos-fetch = { path = \"../atomos-fetch\" }\n",
                ),
                (
                    "crates/atomos-setup/src/main.rs",
                    "fn main() { let _ = atomos_fetch::machine; }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program making the source in its main, its tests naming a reason",
            files: &[
                WORKSPACE,
                PASSING_LIBRARY,
                (
                    "crates/atomos-fetch/src/lib.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\npub fn run(checked: Checked) {}\n\n#[cfg(test)]\nmod tests {\n    use atomos_cryptography::tls::revocation::{Checked, Unchecked};\n    fn unchecked() -> Checked { Checked::Not(Unchecked::TestAuthority) }\n}\n",
                ),
                (
                    "crates/atomos-fetch/tests/run.rs",
                    "use atomos_cryptography::tls::revocation::{Checked, Unchecked};\nfn main() { atomos_fetch::run(Checked::Not(Unchecked::TestAuthority)); }\n",
                ),
                THE_SOURCE,
                THE_SOURCE_S_CODE,
                SOURCED_PROGRAM,
                (
                    "crates/atomos-feeds/src/main.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\nuse atomos_revocation::machine::Machine;\nfn main() { if let Ok(machine) = Machine::open() { atomos_fetch::run(Checked::By(machine)); } }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program with a loop of its own, and one handing the source on as a function",
            files: &[
                WORKSPACE,
                THE_SOURCE,
                THE_SOURCE_S_CODE,
                (
                    "crates/atomos-time/Cargo.toml",
                    "[package]\nname = \"atomos-time\"\n\n[dependencies]\natomos-revocation = { workspace = true }\n",
                ),
                (
                    "crates/atomos-time/src/main.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\nuse atomos_revocation::machine::Machine;\nfn main() { let _ = Machine::open_in_loop(); atomos_time::serve::run(Machine::open); }\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a program reaching only a device's client, a Checked of another kind and a test's world",
            files: &[
                WORKSPACE,
                (
                    "crates/atomos-cryptography/Cargo.toml",
                    "[package]\nname = \"atomos-cryptography\"\n",
                ),
                (
                    "crates/atomos-cryptography/src/tls/revocation.rs",
                    "pub enum Checked { Not(Unchecked) }\npub enum Unchecked { TestAuthority }\nfn f() { let _ = super::revocation::Unchecked::TestAuthority; }\n",
                ),
                (
                    "crates/atomos-https/Cargo.toml",
                    "[package]\nname = \"atomos-https\"\n\n[dependencies]\natomos-cryptography = { path = \"../atomos-cryptography\" }\n",
                ),
                (
                    "crates/atomos-https/src/client.rs",
                    "use atomos_cryptography::tls::revocation::Checked;\npub fn new(checked: Checked) {}\npub fn for_device() {}\n",
                ),
                (
                    "crates/atomos-scand/Cargo.toml",
                    "[package]\nname = \"atomos-scand\"\n\n[dependencies]\natomos-https = { path = \"../atomos-https\" }\natomos-archive-read = { path = \"../atomos-archive-read\" }\n",
                ),
                (
                    "crates/atomos-scand/src/main.rs",
                    "// Not revocation::Checked: a comment.\nfn main() { atomos_https::for_device(); let _ = \"revocation::Unchecked\"; }\n",
                ),
                (
                    "crates/atomos-archive-read/Cargo.toml",
                    "[package]\nname = \"atomos-archive-read\"\n",
                ),
                (
                    "crates/atomos-archive-read/src/zip.rs",
                    "pub struct Checked<R>(R);\n",
                ),
                (
                    "crates/atomos-testd/Cargo.toml",
                    "[package]\nname = \"atomos-testd\"\n\n[package.metadata.atomos]\ndomain = \"test\"\n\n[dependencies]\natomos-https = { path = \"../atomos-https\" }\n",
                ),
                (
                    "crates/atomos-testd/src/main.rs",
                    "use atomos_cryptography::tls::revocation::{Checked, Unchecked};\nfn main() { let _ = Checked::Not(Unchecked::TestAuthority); }\n",
                ),
            ],
            links: &[],
        },
    ]),
};

#[cfg(test)]
mod tests {
    use atomos_testkit::workspace::crate_directories;

    use super::{REVOCATION, held, is_program, sourced};
    use crate::{Tree, workspace};

    /// Verifies: REQ-CI-6206. Technique: partition. Oracle: specification.
    /// Decision 0415 item 5: a judgement passed in a program's main, in its
    /// library, in a group of its own, a reason in a product, a source a
    /// test's alone, a source of no crate the program links and a file no
    /// lexer reads are each found, and no passer is.
    #[test]
    fn each_program_without_a_source_and_each_reason_is_found_where_it_is() {
        for breaker in REVOCATION.breakers.all() {
            let found = sourced(&breaker.tree());
            assert!(!found.is_empty(), "{}", breaker.name);
            assert!(
                found.iter().all(|finding| finding.rule == "C-CRYPTO-4"),
                "{}: {found:?}",
                breaker.name
            );
        }
        for passer in REVOCATION.passers.all() {
            let found = sourced(&passer.tree());
            assert!(found.is_empty(), "{}: {found:?}", passer.name);
        }
    }

    /// Verifies: REQ-CI-6206. Technique: scenario. Oracle: specification.
    /// The finding is at the program's manifest and names the package's
    /// own file that names `Checked`, and a reason is said at its own line
    /// and column.
    #[test]
    fn a_finding_names_the_program_s_file_and_a_reason_its_place() {
        for (breaker, file) in [
            (0, "crates/atomos-feeds/src/main.rs"),
            (1, "crates/atomos-feeds/src/fetch.rs"),
        ] {
            let found = sourced(&REVOCATION.breakers.all()[breaker].tree());
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].path, "crates/atomos-feeds/Cargo.toml");
            assert!(
                found[0]
                    .message
                    .contains(&format!("({file} names Checked)")),
                "{found:?}"
            );
        }
        let named = sourced(&REVOCATION.breakers.all()[3].tree());
        assert_eq!(named.len(), 1, "{named:?}");
        assert_eq!(
            (named[0].path.as_str(), named[0].line, named[0].column),
            ("crates/atomos-node/src/cluster.rs", 2, 39)
        );
    }

    /// Verifies: REQ-CI-6206. Technique: boundary. Oracle: specification.
    /// A workspace without a root manifest holds no program, and a crate
    /// that passes a judgement but is no program is no finding.
    #[test]
    fn a_library_alone_and_no_workspace_are_no_finding() {
        let mut library = Tree::new();
        for (path, text) in [
            super::WORKSPACE,
            super::PASSING_LIBRARY,
            super::PASSING_LIBRARY_S_CODE,
        ] {
            library.insert(path, text);
        }
        assert_eq!(sourced(&library), []);
        let breaker = REVOCATION.breakers.all()[0].tree();
        let mut rootless = Tree::new();
        for (path, bytes) in breaker.under(&["crates/"]) {
            rootless.insert(path, bytes);
        }
        assert_eq!(sourced(&rootless), []);
    }

    /// Verifies: REQ-CI-6206. Technique: scenario. Oracle: specification.
    /// C-CRYPTO-4 never passes emptily on atomos's own workspace: its
    /// programs are found by their binary targets, the time service among
    /// them.
    #[test]
    fn atomos_s_own_programs_are_found() {
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml",
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml"))
                .expect("the workspace's manifest"),
        );
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        for directory in crate_directories(crates).expect("the crates listed") {
            let within = directory.strip_prefix(crates).expect("under the crates");
            let within = within.to_string_lossy();
            tree.insert(
                format!("crates/{within}/Cargo.toml"),
                std::fs::read(directory.join("Cargo.toml")).expect("a manifest"),
            );
            if let Ok(main) = std::fs::read(directory.join("src/main.rs")) {
                tree.insert(format!("crates/{within}/src/main.rs"), main);
            }
        }
        let read = workspace::read(&tree);
        let programs: Vec<&str> = read
            .members
            .iter()
            .filter(|member| is_program(&tree, member))
            .map(|member| member.name.as_str())
            .collect();
        assert!(programs.len() > 20, "{programs:?}");
        assert!(programs.contains(&"atomos-time"), "{programs:?}");
    }

    /// Verifies: REQ-REVOCATION-30. Technique: exhaustive. Oracle: specification.
    /// Every program of atomos's own workspace that opens or takes TLS
    /// and verifies its peer, named one by one: the rule holds each of
    /// them, and finds none of them without its source. A program that
    /// comes to verify a peer, or stops, changes this list.
    #[test]
    fn every_program_that_verifies_a_tls_peer_is_named_and_makes_its_source() {
        // The workspace's manifest and its crates, each named, never the
        // repository's root: the affected stage refuses a test that reads it.
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.toml");
        let mut tree = Tree::new();
        tree.insert(
            "Cargo.toml",
            std::fs::read(manifest).expect("the workspace's manifest"),
        );
        let crates = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates"));
        for directory in crate_directories(crates).expect("the crates listed") {
            let within = directory.strip_prefix(crates).expect("under the crates");
            let within = within.to_string_lossy().into_owned();
            tree.insert(
                format!("crates/{within}/Cargo.toml"),
                std::fs::read(directory.join("Cargo.toml")).expect("a manifest"),
            );
            let mut directories = vec![directory.join("src")];
            while let Some(at) = directories.pop() {
                let Ok(entries) = std::fs::read_dir(&at) else {
                    continue;
                };
                for entry in entries {
                    let path = entry.expect("an entry").path();
                    if path.is_dir() {
                        directories.push(path);
                    } else if path.extension().is_some_and(|extension| extension == "rs") {
                        let inside = path.strip_prefix(&directory).expect("in the crate");
                        tree.insert(
                            format!("crates/{within}/{}", inside.to_string_lossy()),
                            std::fs::read(&path).expect("a source file"),
                        );
                    }
                }
            }
        }
        let (found, mut judging) = held(&tree);
        judging.sort();
        assert_eq!(
            judging,
            [
                "atomos-cli",
                "atomos-dyndns",
                "atomos-exchange-rates",
                "atomos-feeds",
                "atomos-forecasts",
                "atomos-location",
                "atomos-manual-build",
                "atomos-node",
                "atomos-time",
                "atomos-update",
            ]
        );
        assert_eq!(found, []);
    }
}
