// SPDX-License-Identifier: Apache-2.0

//! §5d rules 23 and 26, read from the attributes and the macros of
//! every Rust file: a suppressed lint says why, and an enum, a macro and an
//! unreachable place say what a reader and an exhaustive match must find.
//!
//! [`SUPPRESSIONS`] (§5d rule 23): every `allow` and every `expect`
//! carries its `reason = "..."`, and the reason says something -- why this
//! specific case is sound. §3's `allow(unsafe_code)`, written as an
//! attribute of its own, keeps its justification as a `//` comment on its
//! line instead, after it, as §3 words it. Clippy's
//! `allow_attributes_without_reason` holds an `allow` of the workspace's
//! crates; the rule holds an `expect` too, the fuzz targets, which take no
//! lints of the workspace, and one under a `cfg_attr`.
//!
//! [`EXPLICIT`] (§5d rule 26): no `#[non_exhaustive]` -- every match on
//! a type of the workspace is the workspace's own, and an exhaustive one
//! finds a new variant; no `#[macro_use]` -- a macro is re-exported after
//! its definition with `pub(crate) use` and imported by its path, as any
//! item is; and every `unreachable!` says in its message why the code
//! cannot get there. Clippy's `macro_use_imports` (pedantic, denied) holds
//! only a `#[macro_use] extern crate` whose macros a crate of the
//! workspace uses; the rest no lint holds.
//!
//! Both read a file's tokens, as the compiler lexes them, read flat
//! ([`crate::flat`]), under `crates/` and `fuzz/targets/` -- where all of
//! the repository's Rust is today; the shell read every `.rs` of the
//! index, so a Rust file put elsewhere is a
//! narrowing this rule does not see, and the places to widen: an attribute
//! is read wherever it stands -- outer or inner, on an item, a field, a
//! statement or an expression, inside a macro's body, and as each attribute
//! a `cfg_attr` applies, at any depth -- and a comment or a literal is
//! none. The ported shell checks read the text: `check_allow_comments` read
//! every line with awk, from `#[allow(` or `#[expect(` to the first `)]`,
//! and `check_attributes` its text with comments and literals blanked by
//! regular expressions. The rules differ where the text is not the code:
//! an attribute in a string or a comment, which `check_allow_comments`
//! read, is none; an attribute under a `cfg_attr`, which neither read, is
//! one; a reason that is blank, and an `unreachable!` whose message is an
//! empty string, which both passed, say nothing and are found; and an
//! `allow(unsafe_code)` under a `cfg_attr` is no attribute of §3's
//! wording, and needs its reason. Where they cannot read, they say so: a
//! file that does not lex, a symbolic link among the crates' files, and a
//! tree with no Rust of the crates at all, which is no pass.

use crate::flat::{Delimiter, Ident, Stream, Token};
use crate::syntax::{is_punct, is_rust, lexed, place};
use crate::unsafety::{attribute, is_separator, links, streams, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The id of [`SUPPRESSIONS`] (decision 0279).
const SUPPRESSIONS_ID: &str = "C-LINTS-1";

/// The id of [`EXPLICIT`] (decision 0279).
const EXPLICIT_ID: &str = "C-FORM-5";

/// Where the repository's Rust is: the workspace's crates, and the fuzz
/// project's targets.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// What a suppression without its reason is told.
const UNREASONED: &str = "suppresses a lint without its reason: write #[expect(lint, reason = \
                          \"...\")], saying why this specific case is sound, not that the lint \
                          is noisy";

/// What a suppression whose reason is blank is told.
const BLANK: &str = "suppresses a lint with a reason that says nothing: say why this specific \
                     case is sound";

/// What §3's lift without its comment is told.
const UNCOMMENTED: &str = "lifts unsafe_code without the justification \u{a7}3 words beside it: \
                           say, in a // comment on its line after it, which exception of \u{a7}3 \
                           this is and what it covers";

/// What a `#[non_exhaustive]` is told.
const NON_EXHAUSTIVE: &str = "marks a type #[non_exhaustive]: take it out -- every match on it is \
                              the workspace's own, and an exhaustive one finds a new variant";

/// What a `#[macro_use]` is told.
const MACRO_USE: &str = "imports macros with #[macro_use]: re-export each macro after its \
                         definition with pub(crate) use, and import it by its path where it is \
                         used";

/// What an `unreachable!` without its message is told.
const SILENT: &str =
    "has an unreachable! that does not say why: say, in its message, why the code cannot get there";

/// §5d rule 23.
pub(crate) const SUPPRESSIONS: Rule = Rule {
    id: SUPPRESSIONS_ID,
    statement: "every allow and expect says why in its reason, and \u{a7}3's allow(unsafe_code) in \
            its comment",
    verifies: &["REQ-CI-32"],
    // Positive (decision 0279; measurement 0182 classes the check so):
    // every suppression of a lint states its reason.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check: suppressions,
    breakers: Cases::of(&[
        Breaker {
            name: "an expect without its reason",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[expect(clippy::too_many_lines)]\nfn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "suppresses a lint without its reason",
            }]),
        },
        Breaker {
            name: "an inner allow without its reason",
            files: &[("crates/atomos-a/src/lib.rs", "#![allow(dead_code)]\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "suppresses a lint without its reason",
            }]),
        },
        Breaker {
            name: "an expect whose list runs over lines, and no reason in it",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[expect(\n    clippy::too_many_lines,\n    clippy::cast_possible_truncation,\n)]\n\
                 fn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "suppresses a lint without its reason",
            }]),
        },
        Breaker {
            name: "an expect a cfg_attr applies, without its reason",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[cfg_attr(unix, cfg_attr(test, expect(dead_code)))]\nfn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "suppresses a lint without its reason",
            }]),
        },
        Breaker {
            name: "a reason that is blank",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[expect(dead_code, reason = \"  \")]\nfn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "with a reason that says nothing",
            }]),
        },
        Breaker {
            name: "a reason that is no text",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[expect(dead_code, reason = 1)]\nfn f() {}\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "with a reason that says nothing",
            }]),
        },
        Breaker {
            name: "the lift of unsafe_code without its comment",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)]\n// \u{a7}3: the calls into Mesa.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 1,
                says: "lifts unsafe_code without the justification",
            }]),
        },
        Breaker {
            name: "the lift of unsafe_code under a cfg_attr, a comment beside it",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![cfg_attr(unix, allow(unsafe_code))] // \u{a7}3: the calls into Mesa.\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-graphics/src/raw/mod.rs",
                line: 1,
                says: "suppresses a lint without its reason",
            }]),
        },
        Breaker {
            name: "an allow in a macro's body, and one in a fuzz target",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "macro_rules! m { () => { #[allow(dead_code)] fn f() {} } }\n",
                ),
                (
                    "fuzz/targets/read.rs",
                    "fn main() { #[expect(unused_variables)] let x = 1; }\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 1,
                    says: "suppresses a lint without its reason",
                },
                Expected {
                    path: "fuzz/targets/read.rs",
                    line: 1,
                    says: "suppresses a lint without its reason",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/atomos-a/src/plan.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[("crates/atomos-a/build.rs", "fn main() {}")],
            links: &["crates/atomos-a/src/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/linked.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("fuzz/targets/read.rs", "fn main() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "suppressions with their reasons, written in every way",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#![allow(clippy::module_name_repetitions, reason = \"the module's name is the \
                 type's\")]\n\
                 #[expect(\n    dead_code,\n    reason = r#\"read by the \"build\" script\"#,\n)]\n\
                 #[cfg_attr(test, expect(dead_code, reason = \"used in production only\"))]\n\
                 fn f(#[expect(unused_variables, reason = \"a callback's\")] x: u8) {}\n",
            )],
            links: &[],
        },
        Case {
            name: "the lift of unsafe_code with its comment",
            files: &[(
                "crates/atomos-graphics/src/raw/mod.rs",
                "#![allow(unsafe_code)] // \u{a7}3, decision 0113: the calls into Mesa.\n\
                 #[allow(unsafe_code)]// \u{a7}3: the one call.\nfn f() {}\n",
            )],
            links: &[],
        },
        Case {
            name: "what is no suppression: other levels, other attributes, comments and literals",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "#![deny(unsafe_code)]\n#![forbid(missing_docs)]\n#[warn(dead_code)]\n\
                     #[rustfmt::skip]\n#[allow::reason]\n#[doc = \"#[allow(dead_code)]\"]\n\
                     // #[expect(dead_code)]\n/// #[allow(dead_code)]\n\
                     const A: &str = \"#[expect(dead_code)]\";\n",
                ),
                ("crates/atomos-a/data/plan.txt", "#[allow(dead_code)]\n"),
                ("docs/plan.rs", "#[allow(dead_code)]\n"),
            ],
            links: &[],
        },
    ]),
};

/// §5d rule 26.
pub(crate) const EXPLICIT: Rule = Rule {
    id: EXPLICIT_ID,
    statement: "no #[non_exhaustive] and no #[macro_use], and every unreachable! says why",
    verifies: &["REQ-CI-33", "C-PANIC-2"],
    // Positive, of the properties the scan approximates (decision 0279;
    // measurement 0182 classes the check a rule): every match on a type of
    // the workspace is exhaustive, every macro is reached by its path, and
    // every unreachable place says why. Their construction is a lint the
    // workspace does not have but for `#[macro_use] extern crate`
    // (macro_use_imports); writing one is no lane's yet.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Tokens,
    check: explicit,
    breakers: Cases::of(&[
        Breaker {
            name: "an enum marked non_exhaustive",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "#[derive(Debug)]\n#[non_exhaustive]\npub enum Kind { A, B }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 2,
                says: "marks a type #[non_exhaustive]",
            }]),
        },
        Breaker {
            name: "a variant marked non_exhaustive under a cfg_attr",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "pub enum Kind { #[cfg_attr(unix, non_exhaustive)] A { x: u8 } }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "marks a type #[non_exhaustive]",
            }]),
        },
        Breaker {
            name: "a module's macros imported with macro_use",
            files: &[("crates/atomos-a/src/lib.rs", "#[macro_use]\nmod macros;\n")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "imports macros with #[macro_use]",
            }]),
        },
        Breaker {
            name: "a crate's macros imported with macro_use in a fuzz target",
            files: &[
                (
                    "crates/atomos-a/src/lib.rs",
                    "pub use libfuzzer_sys::fuzz_target;\n",
                ),
                (
                    "fuzz/targets/read.rs",
                    "#[macro_use(fuzz_target)]\nextern crate libfuzzer_sys;\n",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read.rs",
                line: 1,
                says: "imports macros with #[macro_use]",
            }]),
        },
        Breaker {
            name: "an unreachable without its message",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "fn f(x: u8) -> u8 { match x { 0 => 1, _ => unreachable!() } }\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 1,
                says: "has an unreachable! that does not say why",
            }]),
        },
        Breaker {
            name: "an unreachable by its path, in braces, and in brackets with an empty message",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "fn f() { core::unreachable! {} }\nfn g() { std::unreachable![\"\"] }\n",
            )],
            links: &[],
            expects: Cases::of(&[
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 2,
                    says: "has an unreachable! that does not say why",
                },
                Expected {
                    path: "crates/atomos-a/src/plan.rs",
                    line: 1,
                    says: "has an unreachable! that does not say why",
                },
            ]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/atomos-a/src/plan.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/plan.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
        Breaker {
            name: "a symbolic link to a Rust file",
            files: &[("crates/atomos-a/build.rs", "fn main() {}")],
            links: &["crates/atomos-a/src/linked.rs"],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/linked.rs",
                line: 0,
                says: "is a symbolic link",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("fuzz/targets/read.rs", "fn main() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
    ]),
    passers: Cases::of(&[
        Case {
            name: "macros by their paths, exhaustive types and unreachable places that say why",
            files: &[(
                "crates/atomos-a/src/plan.rs",
                "macro_rules! said { () => {} }\npub(crate) use said;\n\
                 pub enum Kind { A, B }\n\
                 fn f(x: u8) -> u8 { match x { 0 => 1, 1 => unreachable!(\"x is a bit\"), \
                 _ => std::unreachable!(\"{x} is a bit\") } }\n",
            )],
            links: &[],
        },
        Case {
            name: "what only names them: comments, literals, other attributes and macros",
            files: &[
                (
                    "crates/atomos-a/src/plan.rs",
                    "// #[non_exhaustive] and unreachable!()\n\
                     /// #[macro_use]\n\
                     const A: &str = \"#[non_exhaustive] unreachable!()\";\n\
                     #[expect(unreachable_code, reason = \"the lint's name\")]\n\
                     #[macro_use_x]\n#[non_exhaustive::x]\n#[doc = \"non_exhaustive\"]\n\
                     macro_rules! unreachable_twice { () => {} }\n\
                     fn f() { unreachable_twice!(); unreachable(); let unreachable = 1; }\n",
                ),
                (
                    "crates/atomos-a/data/plan.txt",
                    "#[non_exhaustive]\nunreachable!()\n",
                ),
            ],
            links: &[],
        },
    ]),
};

/// A place in a file that breaks a rule, its line and column, and what
/// it is told.
type Said = ((usize, usize), &'static str);

/// One attribute an attribute's tokens apply: its name, a single word,
/// and the tokens of its list -- `allow(..)` -- where it has one, and
/// whether a `cfg_attr` applies it.
struct Applied<'a> {
    /// Its name.
    name: Ident<'a>,
    /// The tokens within its parentheses; none where it is no list.
    list: Option<Vec<Token<'a>>>,
    /// Whether a `cfg_attr` applies it, rather than the attribute itself.
    conditional: bool,
}

/// Each attribute `body`, an attribute's tokens within its brackets or a
/// `cfg_attr`'s part, applies, into `applied`: the body itself, or, for a
/// `cfg_attr`, each attribute after its predicate, at any depth. A path of
/// more than one segment, `rustfmt::skip`, names none of the rules'.
fn apply<'a>(body: &[Token<'a>], conditional: bool, applied: &mut Vec<Applied<'a>>) {
    let Some(Token::Ident(name)) = body.first() else {
        return;
    };
    if is_separator(body, 1) {
        return;
    }
    let list = match body.get(1) {
        Some(Token::Group(group)) if group.delimiter() == Delimiter::Parenthesis => {
            Some(group.stream().into_iter().collect::<Vec<_>>())
        }
        _ => None,
    };
    if name == "cfg_attr"
        && let Some(parts) = &list
    {
        for part in parts.split(|token| is_punct(Some(token), ',')).skip(1) {
            apply(part, true, applied);
        }
        return;
    }
    applied.push(Applied {
        name: *name,
        list,
        conditional,
    });
}

/// Every attribute `streams`, a file's of `text`, apply, each with the
/// text that follows the attribute on its line: the place of a `//`
/// comment beside it.
fn applied<'a, 't>(text: &'t str, streams: &[Vec<Token<'a>>]) -> Vec<(Applied<'a>, &'t str)> {
    let mut found = Vec::new();
    for stream in streams {
        for at in 0..stream.len() {
            let Some((inner, body)) = attribute(stream, at) else {
                continue;
            };
            // The brackets, after the `#` and, for an inner one, its `!`.
            let end = stream[at + 1 + usize::from(inner)].span().byte_range().end;
            let after = text.get(end..).unwrap_or_default();
            let after = after.split('\n').next().unwrap_or_default();
            let mut applied = Vec::new();
            apply(&body, false, &mut applied);
            found.extend(applied.into_iter().map(|each| (each, after)));
        }
    }
    found
}

/// What `list`, a suppression's, says of its reason: `Some(true)` where it
/// is a text that says something, `Some(false)` where it is a blank text or
/// no text, and `None` where the list has none.
fn reason(list: &[Token<'_>]) -> Option<bool> {
    let at = (0..list.len()).find(|&at| {
        matches!(&list[at], Token::Ident(word) if word == "reason")
            && is_punct(list.get(at + 1), '=')
    })?;
    let said = match list.get(at + 2) {
        Some(Token::Literal(literal)) => {
            literal.value().is_some_and(|text| !text.trim().is_empty())
        }
        _ => false,
    };
    Some(said)
}

/// Whether `applied` is §3's lift as §3 words it: an attribute of
/// its own, `allow(unsafe_code)` and nothing else in its list.
fn is_section_3_lift(applied: &Applied<'_>) -> bool {
    !applied.conditional
        && applied.name == "allow"
        && matches!(
            applied.list.as_deref(),
            Some([Token::Ident(lint)]) if lint == "unsafe_code"
        )
}

/// What each suppression of a file, read from `text` and its `tokens`,
/// breaks of §5d rule 23: its place, and what it is told.
fn unreasoned(text: &str, tokens: Stream<'_>) -> Vec<Said> {
    let mut found = Vec::new();
    for (applied, after) in applied(text, &streams(tokens)) {
        let Some(list) = &applied.list else {
            continue;
        };
        if applied.name != "allow" && applied.name != "expect" {
            continue;
        }
        let message = match reason(list) {
            Some(true) => continue,
            Some(false) => BLANK,
            None if is_section_3_lift(&applied) => {
                if after.trim_start().starts_with("//") {
                    continue;
                }
                UNCOMMENTED
            }
            None => UNREASONED,
        };
        found.push((place(applied.name.span()), message));
    }
    found
}

/// What `tokens`, a file's, break of §5d rule 26: each
/// `#[non_exhaustive]`, each `#[macro_use]` and each `unreachable!` without
/// its message, by its place.
fn hidden(text: &str, tokens: Stream<'_>) -> Vec<Said> {
    let streams = streams(tokens);
    let mut found: Vec<Said> = applied(text, &streams)
        .into_iter()
        .filter_map(|(applied, _)| {
            let message = if applied.name == "non_exhaustive" {
                NON_EXHAUSTIVE
            } else if applied.name == "macro_use" {
                MACRO_USE
            } else {
                return None;
            };
            Some((place(applied.name.span()), message))
        })
        .collect();
    for stream in &streams {
        for at in 0..stream.len() {
            if let Token::Ident(word) = &stream[at]
                && word == "unreachable"
                && is_punct(stream.get(at + 1), '!')
                && let Some(Token::Group(message)) = stream.get(at + 2)
                && is_silent(message.stream())
            {
                found.push((place(word.span()), SILENT));
            }
        }
    }
    found
}

/// Whether `message`, an `unreachable!`'s, says nothing: no tokens, or one
/// text that is blank.
fn is_silent(message: Stream<'_>) -> bool {
    let tokens: Vec<Token<'_>> = message.into_iter().collect();
    match tokens.as_slice() {
        [] => true,
        [Token::Literal(literal)] => literal.value().is_some_and(|text| text.trim().is_empty()),
        _ => false,
    }
}

/// What `judge` finds in each Rust file under [`PLACES`], as findings of
/// `paragraph`; a file that does not lex, a symbolic link among the
/// crates' files and a tree with no Rust of the crates are findings too.
fn judged(
    tree: &Tree,
    paragraph: &'static str,
    judge: fn(&str, Stream<'_>) -> Vec<Said>,
) -> Vec<Finding> {
    let mut findings = links(tree, PLACES, paragraph);
    findings.extend(unread(tree, paragraph));
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) {
            continue;
        }
        match lexed(path, bytes, paragraph) {
            Err(unlexed) => findings.push(unlexed),
            Ok((text, tokens)) => {
                findings.extend(judge(text, tokens.stream()).into_iter().map(
                    |((line, column), message)| Finding {
                        path: path.to_owned(),
                        line,
                        column,
                        rule: paragraph,
                        message: message.to_owned(),
                    },
                ));
            }
        }
    }
    findings
}

/// Every suppression of the tree that does not say why.
fn suppressions(tree: &Tree) -> Vec<Finding> {
    judged(tree, SUPPRESSIONS_ID, unreasoned)
}

/// Every `#[non_exhaustive]`, `#[macro_use]` and silent `unreachable!` of
/// the tree.
fn explicit(tree: &Tree) -> Vec<Finding> {
    judged(tree, EXPLICIT_ID, hidden)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{EXPLICIT, SUPPRESSIONS, hidden, unreasoned};
    use crate::syntax::lexed;
    use crate::{Rule, Tree};

    /// What `rule` finds in a tree of one file, `text` at `path`, said as
    /// the driver says it.
    fn found(rule: &Rule, path: &str, text: &str) -> Vec<String> {
        let mut tree = Tree::new();
        tree.insert(path, text);
        let mut found: Vec<String> = (rule.check)(&tree)
            .iter()
            .map(ToString::to_string)
            .collect();
        found.sort();
        found
    }

    /// What each breaker of each rule is found for: its name, and how each
    /// of its findings' messages starts.
    const FOUND_FOR: &[(&str, &str)] = &[
        (
            "an expect without its reason",
            "suppresses a lint without its reason",
        ),
        (
            "an inner allow without its reason",
            "suppresses a lint without its reason",
        ),
        (
            "an expect whose list runs over lines, and no reason in it",
            "suppresses a lint without its reason",
        ),
        (
            "an expect a cfg_attr applies, without its reason",
            "suppresses a lint without its reason",
        ),
        (
            "a reason that is blank",
            "suppresses a lint with a reason that says nothing",
        ),
        (
            "a reason that is no text",
            "suppresses a lint with a reason that says nothing",
        ),
        (
            "the lift of unsafe_code without its comment",
            "lifts unsafe_code without the justification",
        ),
        (
            "the lift of unsafe_code under a cfg_attr, a comment beside it",
            "suppresses a lint without its reason",
        ),
        (
            "an allow in a macro's body, and one in a fuzz target",
            "suppresses a lint without its reason",
        ),
        (
            "a Rust file that does not lex",
            "is no Rust the rule can read",
        ),
        ("a symbolic link to a Rust file", "is a symbolic link"),
        (
            "no Rust file of the crates to read",
            "holds no Rust file to read",
        ),
        (
            "an enum marked non_exhaustive",
            "marks a type #[non_exhaustive]",
        ),
        (
            "a variant marked non_exhaustive under a cfg_attr",
            "marks a type #[non_exhaustive]",
        ),
        (
            "a module's macros imported with macro_use",
            "imports macros with #[macro_use]",
        ),
        (
            "a crate's macros imported with macro_use in a fuzz target",
            "imports macros with #[macro_use]",
        ),
        (
            "an unreachable without its message",
            "has an unreachable! that does not say why",
        ),
        (
            "an unreachable by its path, in braces, and in brackets with an empty message",
            "has an unreachable! that does not say why",
        ),
        (
            "a Rust file that does not lex",
            "is no Rust the rule can read",
        ),
        ("a symbolic link to a Rust file", "is a symbolic link"),
        (
            "no Rust file of the crates to read",
            "holds no Rust file to read",
        ),
    ];

    /// Verifies: REQ-CI-32, REQ-CI-33. Technique: partition. Oracle:
    /// specification.
    /// Each breaker of each rule -- a class of what §5d rules 23 and 26
    /// refuse -- is found for what it breaks, and not for being unread.
    #[test]
    fn each_breaker_is_found_for_what_it_breaks_not_for_being_unread() {
        let breakers: Vec<_> = [SUPPRESSIONS, EXPLICIT]
            .iter()
            .flat_map(|rule| {
                rule.breakers
                    .all()
                    .iter()
                    .map(move |breaker| (rule, breaker))
            })
            .collect();
        assert_eq!(breakers.len(), FOUND_FOR.len());
        for ((rule, breaker), (name, starts)) in breakers.into_iter().zip(FOUND_FOR) {
            assert_eq!(breaker.name, *name);
            let found = (rule.check)(&breaker.tree());
            assert!(
                !found.is_empty()
                    && found
                        .iter()
                        .all(|finding| finding.message.starts_with(starts)),
                "{name}: {found:?}"
            );
        }
    }

    /// Verifies: REQ-CI-32. Technique: partition. Oracle: specification.
    /// A suppression is found at its name, each of a file's once, and told
    /// what to write; a reason anywhere in its list, and §3's lift with
    /// its comment, pass.
    #[test]
    fn a_suppression_is_found_at_its_name_and_told_what_to_write() {
        let path = "crates/atomos-a/src/plan.rs";
        assert_eq!(
            found(
                &SUPPRESSIONS,
                path,
                "#[expect(dead_code)]\nfn f() {}\n\n    #![allow(\n        dead_code)]\n"
            ),
            [
                "crates/atomos-a/src/plan.rs:1:3: suppresses a lint without its reason: write \
                 #[expect(lint, reason = \"...\")], saying why this specific case is sound, not \
                 that the lint is noisy (C-LINTS-1)",
                "crates/atomos-a/src/plan.rs:4:8: suppresses a lint without its reason: write \
                 #[expect(lint, reason = \"...\")], saying why this specific case is sound, not \
                 that the lint is noisy (C-LINTS-1)",
            ]
        );
        // A reason before the lints, and a comment under the lift on the
        // next line, which is not beside it.
        let lifted = |text: &str| {
            let (text, tokens) = lexed("a.rs", text.as_bytes(), "\u{a7}0").expect("lexed");
            unreasoned(text, tokens.stream())
                .into_iter()
                .map(|(place, _)| place)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            lifted("#[expect(reason = \"x\", dead_code)]\nfn f() {}"),
            []
        );
        assert_eq!(lifted("#![allow(unsafe_code)]\n// \u{a7}3\n"), [(1, 4)]);
        assert_eq!(lifted("#![allow(unsafe_code)] // \u{a7}3\n"), []);
        // The lift of more than unsafe_code is a suppression like any.
        assert_eq!(
            lifted("#![allow(unsafe_code, dead_code)] // \u{a7}3\n"),
            [(1, 4)]
        );
        assert_eq!(lifted("#![expect(unsafe_code)] // \u{a7}3\n"), [(1, 4)]);
        // A `reason` that is a lint's path's segment, with no `=`, is none;
        // one that names no text, or nothing, says nothing.
        assert_eq!(lifted("#[allow(clippy::reason)]\nfn f() {}"), [(1, 3)]);
        assert_eq!(
            lifted("#[expect(dead_code, reason = WHY)]\nfn f() {}"),
            [(1, 3)]
        );
        assert_eq!(
            lifted("#[expect(dead_code, reason =)]\nfn f() {}"),
            [(1, 3)]
        );
        // A cfg_attr's empty part, and an attribute that is no path's,
        // apply nothing.
        assert_eq!(
            lifted("#[cfg_attr(unix, expect(dead_code, reason = \"x\"),)]\n#[1]\nfn f() {}"),
            []
        );
    }

    /// Verifies: REQ-CI-33. Technique: partition. Oracle: specification.
    /// Each refused attribute and each silent `unreachable!` is found at its
    /// name, told what to do instead.
    #[test]
    fn a_refused_attribute_and_a_silent_unreachable_are_found_at_their_names() {
        assert_eq!(
            found(
                &EXPLICIT,
                "crates/atomos-a/src/plan.rs",
                "#[non_exhaustive]\npub struct S;\n#[macro_use]\nmod m;\n\
                 fn f() { unreachable!(\"\\t\") }\n"
            ),
            [
                "crates/atomos-a/src/plan.rs:1:3: marks a type #[non_exhaustive]: take it out -- \
                 every match on it is the workspace's own, and an exhaustive one finds a new \
                 variant (C-FORM-5)",
                "crates/atomos-a/src/plan.rs:3:3: imports macros with #[macro_use]: re-export each \
                 macro after its definition with pub(crate) use, and import it by its path where \
                 it is used (C-FORM-5)",
                "crates/atomos-a/src/plan.rs:5:10: has an unreachable! that does not say why: say, \
                 in its message, why the code cannot get there (C-FORM-5)",
            ]
        );
        let hides = |text: &str| {
            let (text, tokens) = lexed("a.rs", text.as_bytes(), "\u{a7}0").expect("lexed");
            hidden(text, tokens.stream()).len()
        };
        // A message that is no literal text, or more than one token, says
        // something the reading does not judge.
        assert_eq!(hides("fn f() { unreachable!(WHY) }"), 0);
        assert_eq!(hides("fn f() { unreachable!(b\"\") }"), 0);
        assert_eq!(hides("fn f() { unreachable!(\"{}\", x) }"), 0);
        // An unreachable! with no group after it is no call of it.
        assert_eq!(hides("macro_rules! m { () => { unreachable! } }"), 0);
        assert_eq!(hides("#[non_exhaustive = \"x\"]\nstruct S;"), 1);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-32. Technique: property. Oracle: invariant.
        /// A suppression of any lint is found without a reason and passed
        /// with one, whatever its lints and its reason's text.
        #[test]
        fn a_reason_that_says_something_is_what_passes_a_suppression(
            lint in "[a-z_]{1,12}",
            reason in "[a-z][a-z ]{0,30}",
            expect in any::<bool>(),
        ) {
            let level = if expect { "expect" } else { "allow" };
            let path = "crates/atomos-a/src/plan.rs";
            let without = format!("#[{level}(clippy::{lint})]\nfn f() {{}}\n");
            prop_assert_eq!(found(&SUPPRESSIONS, path, &without).len(), 1);
            let with = format!(
                "#[{level}(clippy::{lint}, reason = \"{reason}\")]\nfn f() {{}}\n"
            );
            prop_assert_eq!(found(&SUPPRESSIONS, path, &with).len(), 0);
        }
    }
}
