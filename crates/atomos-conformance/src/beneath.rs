// SPDX-License-Identifier: Apache-2.0

//! C-HARDENING-4 (§12, REQ-PERM-280): a program says that it opens files
//! beneath a directory with `openat2(2)` exactly where its crates' code
//! makes the call.
//!
//! systemd's `RestrictSUIDSGID=`, which every unit's baseline holds, cannot
//! read the flags `openat2` holds in a struct, so its seccomp rule answers
//! the call `ENOSYS` as a whole (systemd.exec(5)); a program that opens
//! beneath a directory through no link -- the Archive Manager extracting
//! (decision 0114), the search walking a home (decision 0205) -- has no
//! other way, and its unit leaves the directive out where that costs no
//! protection. The unit builders read the fact from the program's row of
//! the table of programs, which its crate declares in
//! `[package.metadata.atomos]` as `opens_beneath = true`
//! (`atomos_programs::Program::opens_beneath`). This rule holds that
//! declaration to the code, both ways: a program declares it if and only
//! if a crate it links -- itself, or one its `[dependencies]` reach, a
//! target's among them, never a build script's or a test's -- names
//! `openat2`, or its number `SYS_openat2`, in its `src/` outside its
//! tests, and is not one of the call's two wrappers, `atomos-syscall` and
//! `atomos-syscall-process`, set aside by name, as every crate that links
//! them would otherwise reach it. Each wrapper is held to define a
//! function of the call's name, so that a wrapper renamed or moved is said
//! rather than lost, and to name the call nowhere else -- only within its
//! own functions of that name -- so that a function of another name that
//! makes the call inside a wrapper, which every crate calling it would
//! reach unseen, is said; a crate that defines one and is no wrapper makes
//! the call as any other.
//!
//! Class P, positive: two statements of one set held equal -- what the
//! programs declare, and what their code reaches. The code is read by its
//! lexemes outside its tests ([`production_lexemes`]): a name in a
//! comment, a string or a test is none, and a renamed import still names
//! the call where it is imported. What it cannot see, said: a call through
//! a macro of another crate that names it, which no crate of the workspace
//! has; and code outside the workspace, which it does not read -- a crate
//! of crates.io that makes the call itself (rustix's `openat2`, still in
//! the lock while it is taken out) is reached by no program it can judge.
//! A name in a wrapper falls in the function declared last before it in
//! the file's order, as the wrappers' files nest no function in another.

use std::collections::{BTreeMap, BTreeSet};

use crate::helpers::{Kind, production_lexemes};
use crate::manifests::ROOT;
use crate::syntax::{is_rust, within_crate};
use crate::workspace::{self, Member, Workspace};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-HARDENING-4";

/// The call, by the name every wrapper of it has.
const CALL: &str = "openat2";

/// The call by its number, as libc names it for `syscall(2)`.
const NUMBER: &str = "SYS_openat2";

/// The fact of `[package.metadata.atomos]` that says a program makes it.
const FACT: &str = "opens_beneath";

/// The crates, whose manifests and code the rule reads.
const CRATES: &str = "crates/";

/// A finding of the rule at `path`, line `line`.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The crates that wrap the call, by their packages' names: each defines a
/// function of the call's name, so that every crate linking it would
/// otherwise reach the call by its name alone.
const WRAPPERS: [&str; 2] = ["atomos-syscall", "atomos-syscall-process"];

/// Where a crate's code names the call, and whether it defines it.
#[derive(Debug, Default)]
struct Named {
    /// The first place it names the call, a definition of its own among
    /// them: its path and line.
    first: Option<(String, usize)>,
    /// Whether it defines a function of the call's name: a wrapper of it.
    defines: bool,
}

/// Each crate that makes the call, by its package's name, with the first
/// place its code names it: a path and a line.
type Callers = BTreeMap<String, (String, usize)>;

/// Every crate but a wrapper whose code a program links -- its `src/`,
/// never its build script or its tests -- names the call, with the first
/// place it names it; and a finding for each file that could not be read,
/// for each wrapper that defines no function of the call's name, and for
/// each place a wrapper names the call outside such a function.
fn callers(tree: &Tree, workspace: &Workspace) -> (Callers, Vec<Finding>) {
    let mut named: BTreeMap<String, Named> = BTreeMap::new();
    let mut findings = Vec::new();
    let mentions = |bytes: &[u8]| {
        bytes
            .windows(CALL.len())
            .any(|part| part == CALL.as_bytes())
    };
    let linked_code = |path: &str| is_rust(path) && within_crate(path).starts_with("src/");
    for (path, bytes) in tree
        .under(&[CRATES])
        .filter(|(path, bytes)| linked_code(path) && mentions(bytes))
    {
        let Some(member) = workspace.holding(path) else {
            continue;
        };
        let lexemes = match production_lexemes(path, bytes, ID) {
            Ok(lexemes) => lexemes,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let wraps = WRAPPERS.contains(&member.name.as_str());
        let crate_named = named.entry(member.name.clone()).or_default();
        let name = |kind: &Kind, word: &str| matches!(kind, Kind::Name(name) if name == word);
        let mut after_fn = false;
        // The function the lexeme falls in: the one declared last.
        let mut within: Option<&str> = None;
        for lexeme in lexemes.iter() {
            if name(&lexeme.kind, CALL) || name(&lexeme.kind, NUMBER) {
                crate_named.defines |= after_fn;
                if crate_named.first.is_none() {
                    crate_named.first = Some((path.to_owned(), lexeme.line));
                }
                if wraps && !after_fn && within != Some(CALL) {
                    findings.push(finding(
                        path,
                        lexeme.line,
                        format!(
                            "{} is a wrapper of openat2(2) the rule sets aside, and names the \
                             call in {}, not in a function of the call's name: every crate \
                             that calls it would reach openat2 unseen -- make the call only \
                             within the wrapper's own openat2",
                            member.name,
                            within.map_or_else(
                                || "no function".to_owned(),
                                |function| format!("fn {function}")
                            )
                        ),
                    ));
                }
            }
            if after_fn && let Kind::Name(function) = &lexeme.kind {
                within = Some(function.as_str());
            }
            after_fn = name(&lexeme.kind, "fn");
        }
    }
    for wrapper in workspace
        .members
        .iter()
        .filter(|member| WRAPPERS.contains(&member.name.as_str()))
    {
        if named.get(&wrapper.name).is_some_and(|named| named.defines) {
            continue;
        }
        findings.push(finding(
            &wrapper.path(),
            0,
            format!(
                "{} is a wrapper of openat2(2) the rule sets aside, and its code defines no \
                 function of the call's name: every crate it wraps the call for would reach it \
                 unseen, so name the crate that wraps it now among the rule's wrappers",
                wrapper.name
            ),
        ));
    }
    let callers = named
        .into_iter()
        .filter(|(name, _)| !WRAPPERS.contains(&name.as_str()))
        .filter_map(|(name, named)| named.first.map(|first| (name, first)))
        .collect();
    (callers, findings)
}

/// The members a build of `member` links, itself first, along the edges of
/// `[dependencies]` alone -- a build script's and a test's are no part of
/// the program.
fn linked<'a>(workspace: &'a Workspace, member: &'a Member) -> BTreeSet<&'a str> {
    let mut reached = BTreeSet::new();
    let mut open = vec![member];
    while let Some(next) = open.pop() {
        if reached.insert(next.name.as_str()) {
            open.extend(
                workspace
                    .edges(next)
                    .into_iter()
                    .filter(|(kind, _)| *kind == "normal")
                    .map(|(_, linked)| linked),
            );
        }
    }
    reached
}

/// Every program whose `opens_beneath` is not what its crates' code makes.
fn check(tree: &Tree) -> Vec<Finding> {
    let workspace = workspace::read(tree);
    // No workspace, no program: a tree of another kind, as the CI driver's
    // own tests hand the rules (as C-LICENCE-2 reads it).
    if !workspace.has_root() {
        return Vec::new();
    }
    let (callers, mut findings) = callers(tree, &workspace);
    for member in &workspace.members {
        // A program an image may carry is one that declares its role.
        let Some(facts) = member.metadata() else {
            continue;
        };
        if !facts.contains_key("role") {
            continue;
        }
        let declared = facts.get(FACT) == Some(&toml::Value::Boolean(true));
        let reached = linked(&workspace, member)
            .into_iter()
            .find_map(|name| callers.get(name).map(|place| (name, place)));
        match (declared, reached) {
            (false, Some((caller, (path, line)))) => findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{} opens files beneath a directory with openat2(2) -- {caller} names it at \
                     {path}:{line} -- and does not declare `{FACT} = true` in \
                     [package.metadata.atomos]: its unit's walls read it there, as \
                     RestrictSUIDSGID= answers that call ENOSYS (REQ-PERM-280)",
                    member.name
                ),
            )),
            // An unread manifest may hold the edge that reaches the call.
            (true, None) if workspace.complete => findings.push(finding(
                &member.path(),
                0,
                format!(
                    "{} declares `{FACT} = true`, and no crate it links names openat2(2) in its \
                     code: take the declaration out, or its unit leaves RestrictSUIDSGID= out \
                     for nothing",
                    member.name
                ),
            )),
            _ => {}
        }
    }
    findings
}

/// What the rule reads: the root manifest and every crate's manifest and
/// code.
const PLACES: &[&str] = &[ROOT, CRATES];

/// A workspace of a program, `atomos-a`, a library, `atomos-b`, and the
/// wrapper of the call, `atomos-syscall`.
const ROOT_OF_THREE: (&str, &str) = (
    ROOT,
    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-b\", \"crates/atomos-syscall\"]\n\n\
     [workspace.dependencies]\natomos-b = { path = \"crates/atomos-b\" }\n\
     atomos-syscall = { path = \"crates/atomos-syscall\" }\n",
);

/// The wrapper: it defines the call, and makes it.
const WRAPPER: [(&str, &str); 2] = [
    (
        "crates/atomos-syscall/Cargo.toml",
        "[package]\nname = \"atomos-syscall\"\n",
    ),
    (
        "crates/atomos-syscall/src/lib.rs",
        "//! The wrapper.\n\n/// The call.\npub fn openat2() {\n    raw::openat2();\n}\n",
    ),
];

/// The library, which opens beneath through the wrapper.
const LIBRARY: [(&str, &str); 2] = [
    (
        "crates/atomos-b/Cargo.toml",
        "[package]\nname = \"atomos-b\"\n\n[dependencies]\natomos-syscall = { workspace = true }\n",
    ),
    (
        "crates/atomos-b/src/lib.rs",
        "//! The library.\n\n/// Opens.\npub fn open() {\n    atomos_syscall::openat2();\n}\n",
    ),
];

/// The library, which names the call only where no build of a program
/// makes it: a comment, a string, and its tests.
const LIBRARY_NAMING_IT_ASIDE: [(&str, &str); 2] = [
    (
        "crates/atomos-b/Cargo.toml",
        "[package]\nname = \"atomos-b\"\n\n[dependencies]\natomos-syscall = { workspace = true }\n",
    ),
    (
        "crates/atomos-b/src/lib.rs",
        "//! The library, which says openat2 in its words.\n\n\
         /// Says openat2.\npub fn said() -> &'static str {\n    \"openat2\"\n}\n\n\
         #[cfg(test)]\nmod tests {\n    #[test]\n    fn opens() {\n        \
         atomos_syscall::openat2();\n    }\n}\n",
    ),
];

/// The program's code.
const MAIN: (&str, &str) = ("crates/atomos-a/src/main.rs", "fn main() {}\n");

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a program declares opens_beneath in [package.metadata.atomos] exactly where a crate \
            it links names openat2(2) in its code, a crate that defines the call aside",
    verifies: &[],
    // Positive (decision 0279): what the programs declare and what their
    // code reaches, held equal.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Tokens,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a program that links a library calling openat2 and does not declare it",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n\n\
                     [dependencies]\natomos-b = { workspace = true }\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a opens files beneath a directory with openat2(2) -- atomos-b names it at crates/atomos-b/src/lib.rs:5 -- and does not declare `opens_beneath = true` in",
            }]),
        },
        Breaker {
            name: "a program that calls openat2 itself through a renamed import and does not \
                   declare it",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n\n\
                     [dependencies]\natomos-syscall = { workspace = true }\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "use atomos_syscall::openat2 as beneath;\n\nfn main() {\n    beneath();\n}\n",
                ),
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a opens files beneath a directory with openat2(2) -- atomos-a names it at crates/atomos-a/src/main.rs:1 -- and does not declare `opens_beneath = true`",
            }]),
        },
        Breaker {
            name: "a program that declares opens_beneath and links only the call's wrapper",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n\
                     opens_beneath = true\nrole = \"app\"\n\n\
                     [dependencies]\natomos-syscall = { workspace = true }\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a declares `opens_beneath = true`, and no crate it links names openat2(2) in its code: take the declaration out, or its unit leaves RestrictSUIDSGID=",
            }]),
        },
        Breaker {
            name: "a program that defines a function of the call's name of its own, making it by \
                   its number, and does not declare it",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn openat2() {\n    raw::syscall(raw::SYS_openat2);\n}\n\n\
                     fn main() {\n    openat2();\n}\n",
                ),
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/Cargo.toml",
                line: 0,
                says: "atomos-a opens files beneath a directory with openat2(2) -- atomos-a names it at crates/atomos-a/src/main.rs:1 -- and does not declare `opens_beneath = true`",
            }]),
        },
        Breaker {
            name: "a wrapper of the call that defines no function of its name",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n",
                ),
                MAIN,
                LIBRARY[0],
                (
                    "crates/atomos-b/src/lib.rs",
                    "//! The library.\n\n/// Opens.\npub fn open() {\n    atomos_syscall::beneath();\n}\n",
                ),
                WRAPPER[0],
                (
                    "crates/atomos-syscall/src/lib.rs",
                    "//! The wrapper.\n\n/// The call.\npub fn beneath() {\n    \
                     raw::syscall(raw::SYS_openat2);\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-syscall/src/lib.rs",
                    line: 5,
                    says: "atomos-syscall is a wrapper of openat2(2) the rule sets aside, and names the call in fn beneath, not in a function of the call's name: every crate that calls",
                },
                Expected {
                    path: "crates/atomos-syscall/Cargo.toml",
                    line: 0,
                    says: "atomos-syscall is a wrapper of openat2(2) the rule sets aside, and its code defines no function of the call's name: every crate it wraps the call for would",
                },
            ]),
        },
        Breaker {
            name: "a wrapper of the call with a function of another name that makes it",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                (
                    "crates/atomos-syscall/src/lib.rs",
                    "//! The wrapper.\n\n/// The call.\npub fn openat2() {\n    raw::openat2();\n}\n\n\
                     /// The call under another name.\npub fn open_beneath() {\n    \
                     raw::openat2();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-syscall/src/lib.rs",
                line: 10,
                says: "atomos-syscall is a wrapper of openat2(2) the rule sets aside, and names the call in fn open_beneath, not in a function of the call's name: every crate that",
            }]),
        },
        Breaker {
            name: "a wrapper of the call that hands it out under another name, outside any \
                   function",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                (
                    "crates/atomos-syscall/src/lib.rs",
                    "//! The wrapper.\n\npub use raw::openat2 as beneath;\n\n/// The call.\n\
                     pub fn openat2() {\n    raw::openat2();\n}\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-syscall/src/lib.rs",
                line: 3,
                says: "atomos-syscall is a wrapper of openat2(2) the rule sets aside, and names the call in no function, not in a function of the call's name: every crate that calls",
            }]),
        },
        Breaker {
            name: "a file that names the call and is no Rust the rule can read",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n",
                ),
                (
                    "crates/atomos-a/src/main.rs",
                    "fn main() { openat2(\"unended }\n",
                ),
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/main.rs",
                line: 0,
                says: "is no Rust the rule can read (line 1, column 21: cannot parse string into token stream; the compiler refuses it too)",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "a tree without a workspace's root manifest, which holds no program",
            files: &[MAIN],
            links: &[],
        },
        Case {
            name: "a program that declares opens_beneath and links a library calling openat2",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n\
                     opens_beneath = true\nrole = \"app\"\n\n\
                     [dependencies]\natomos-b = { workspace = true }\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
        },
        Case {
            name: "a program that links only the call's wrapper, a library naming it aside, and \
                   a calling library for its build script and its tests alone",
            files: &[
                (
                    ROOT,
                    "[workspace]\nmembers = [\"crates/atomos-a\", \"crates/atomos-b\", \
                     \"crates/atomos-c\", \"crates/atomos-syscall\"]\n\n\
                     [workspace.dependencies]\natomos-b = { path = \"crates/atomos-b\" }\n\
                     atomos-c = { path = \"crates/atomos-c\" }\n\
                     atomos-syscall = { path = \"crates/atomos-syscall\" }\n",
                ),
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nrole = \"app\"\n\n\
                     [dependencies]\natomos-b = { workspace = true }\n\
                     atomos-syscall = { workspace = true }\n\n\
                     [build-dependencies]\natomos-c = { workspace = true }\n\n\
                     [dev-dependencies]\natomos-c = { workspace = true }\n",
                ),
                MAIN,
                LIBRARY_NAMING_IT_ASIDE[0],
                LIBRARY_NAMING_IT_ASIDE[1],
                (
                    "crates/atomos-c/Cargo.toml",
                    "[package]\nname = \"atomos-c\"\n\n[dependencies]\natomos-syscall = { workspace = true }\n",
                ),
                (
                    "crates/atomos-c/src/lib.rs",
                    "//! The library.\n\n/// Opens.\npub fn open() {\n    atomos_syscall::openat2();\n}\n",
                ),
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
        },
        Case {
            name: "a program that declares opens_beneath in a workspace one of whose manifests \
                   cannot be read, which may hold the edge that reaches the call; and a file \
                   under crates/ of no member that names it",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\n\
                     opens_beneath = true\nrole = \"app\"\n\n\
                     [dependencies]\natomos-b = { workspace = true }\n",
                ),
                MAIN,
                ("crates/atomos-b/Cargo.toml", "[package\n"),
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
                (
                    "crates/stray/src/lib.rs",
                    "//! No member's.\n\n/// Opens.\npub fn open() {\n    openat2();\n}\n",
                ),
            ],
            links: &[],
        },
        Case {
            name: "a library that calls openat2 and is no program",
            files: &[
                ROOT_OF_THREE,
                (
                    "crates/atomos-a/Cargo.toml",
                    "[package]\nname = \"atomos-a\"\n\n[package.metadata.atomos]\nhost = \"tool\"\n\n\
                     [dependencies]\natomos-b = { workspace = true }\n",
                ),
                MAIN,
                LIBRARY[0],
                LIBRARY[1],
                WRAPPER[0],
                WRAPPER[1],
            ],
            links: &[],
        },
    ]),
};
