// SPDX-License-Identifier: Apache-2.0

//! §5d rule 18: a value's word and its text each have one name.
//!
//! The word a variant is written with in a file is `fn word(self) ->
//! &'static str`; a value's one text for a person is its `Display`, and
//! `said()` the sentence it gives the log beside it. So a function
//! `as_str(self)` or `name(self)` -- `self` by value, and nothing else --
//! that returns `&'static str` is a finding: it is `word`. And so is a
//! function `shown`, `described` or `describe` that returns text --
//! `String`, a `&str` of any lifetime, or an `Option` of either -- whatever
//! it takes: it is `said`, the value's `Display`, or a name for what else
//! it makes.
//!
//! Every Rust file under `crates/` and `fuzz/targets/` is read, its tests
//! too, as the compiler's lexer reads it, read flat ([`crate::flat`]) --
//! comments and literals are no code -- and every `fn` with one of the
//! names the rule judges is read as a signature by `syn`, from its tokens
//! made proc-macro2's anew ([`crate::flat::rebuilt`]): a function, a trait's method, and one written in a
//! macro's tokens, a `macro_rules!` body among them, which is code of the
//! crate as much as what is written out. A signature a macro assembles
//! from its variables, `fn $name(self)`, is no signature until it is
//! expanded, and is not read. A file that holds such a signature is first
//! held to the bounds every rule reads within, and read by `syn` as a
//! file: past the bounds, or unread, it is a finding (fail closed), never
//! a parser recursing on what it was given.
//!
//! It ports the shell's `check_text_methods`, whose expressions over the
//! text it reads alike, but where the text is not the code: a `describe`
//! whose parameters hold a parenthesis -- `f: impl Fn() -> T` -- or whose
//! generics nest, which the expression stopped at, is read; a comment
//! nested in a comment is one, as the compiler nests it. Measurement 0182
//! names its construction: one shared trait of the word and the text,
//! which every type with a word implements -- a refactoring of the whole
//! product, not this port's.

use crate::flat::{self, Delimiter, Stream, Token};
use crate::syntax::{self, is_punct, is_rust, lexed, place};
use crate::unsafety::{streams, unread};
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-NAMES-3";

/// Where the Rust files are.
const PLACES: &[&str] = &["crates/", "fuzz/targets/"];

/// The names a variant's word has under another name than `word`.
const WORD: [&str; 2] = ["as_str", "name"];

/// The names a value's text has under another name than `said` or its
/// `Display`.
const SAID: [&str; 3] = ["shown", "described", "describe"];

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "a variant's word is fn word(self) -> &'static str and a value's text its Display or \
            said(), under no other name",
    verifies: &["REQ-CI-45"],
    // A rule (measurement 0182): no other name for the word or the text.
    // The positive property it approximates is that every type with a
    // word or a text has it by one shared trait, 0182's construction, a
    // product-wide refactoring that is not this block's; ported as it is.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::File {
        kinds: &["rs"],
        context: &[],
    },
    places: PLACES,
    reads: Reads::Rust,
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "a variant's word named as_str",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "impl Kind {\n    pub fn as_str(self) -> &'static str { \"a\" }\n}",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 2,
                says: "names a variant's word as_str",
            }]),
        },
        Breaker {
            name: "a trait's word named name, in a fuzz target",
            files: &[
                ("crates/atomos-a/src/lib.rs", "fn f() {}"),
                (
                    "fuzz/targets/read_x.rs",
                    "trait Named { fn name(self) -> & 'static str; }",
                ),
            ],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "fuzz/targets/read_x.rs",
                line: 1,
                says: "names a variant's word name",
            }]),
        },
        Breaker {
            name: "a value's text named described",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "impl Disk { fn described(&self) -> String { String::new() } }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names a value's text described",
            }]),
        },
        Breaker {
            name: "a text named shown, optional, of a lifetime, in a macro's body",
            files: &[(
                "crates/atomos-a/tests/case.rs",
                "macro_rules! m { () => { fn shown<'a>(text: &'a str) -> Option<&'a str> \
                 { None } }; }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/tests/case.rs",
                line: 1,
                says: "names a value's text shown",
            }]),
        },
        Breaker {
            name: "a describe whose parameter holds a parenthesis, which the script's \
                   expression stopped at",
            files: &[(
                "crates/atomos-a/src/lib.rs",
                "fn describe<T: Into<Vec<u8>>>(f: impl Fn() -> T) -> &'static str { \"\" }",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 1,
                says: "names a value's text describe",
            }]),
        },
        Breaker {
            name: "no Rust file of the crates to read",
            files: &[("fuzz/targets/read_x.rs", "fn main() {}")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/",
                line: 0,
                says: "holds no Rust file to read",
            }]),
        },
        Breaker {
            name: "a Rust file that does not lex",
            files: &[("crates/atomos-a/src/lib.rs", "fn f() { \"open }")],
            links: &[],
            expects: Cases::of(&[Expected {
                path: "crates/atomos-a/src/lib.rs",
                line: 0,
                says: "is no Rust the rule can read",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "word, said and Display, and the near misses",
        files: &[
            (
                "crates/atomos-a/src/lib.rs",
                "impl Kind {\n    pub fn word(self) -> &'static str { \"a\" }\n    \
                 fn said(&self) -> String { String::new() }\n    \
                 fn name(&self) -> &'static str { \"a\" }\n    \
                 fn as_str(self, x: u8) -> &'static str { \"a\" }\n    \
                 fn name(self) -> String { String::new() }\n    \
                 fn as_str(mut self) -> &'static str { \"a\" }\n    \
                 fn name(self: Self) -> &'static str { \"a\" }\n    \
                 fn as_str(self) -> &'static mut str { \"a\" }\n    \
                 fn name(self) -> &'static [u8] { b\"a\" }\n    \
                 fn describe(&self) -> Cow<'_, str> { Cow::Borrowed(\"\") }\n    \
                 fn shown(&self) -> &mut str { todo!() }\n    \
                 fn described(&self) -> Option<u8> { None }\n    \
                 fn shown(&self) -> Option<Vec<String>> { None }\n    \
                 fn shown(&self) {}\n}\n\
                 // fn as_str(self) -> &'static str\n\
                 const A: &str = \"fn describe(&self) -> String\";\n\
                 type F = fn(u8) -> String;\n\
                 macro_rules! m { ($n:ident) => { fn $n(self) -> &'static str { \"\" } }; }\n",
            ),
            (
                "crates/atomos-a/data/a.txt",
                "fn as_str(self) -> &'static str",
            ),
        ],
        links: &[],
    }]),
};

/// Whether `path`, a type's path, is the one segment `name`, without
/// arguments.
fn is_named(path: &syn::TypePath, name: &str) -> bool {
    path.qself.is_none() && path.path.is_ident(name)
}

/// Whether `written` is `&'static str`.
fn is_static_str(written: &syn::Type) -> bool {
    matches!(
        written,
        syn::Type::Reference(reference)
            if reference.mutability.is_none()
                && reference.lifetime.as_ref().is_some_and(|lifetime| lifetime.ident == "static")
                && matches!(&*reference.elem, syn::Type::Path(path) if is_named(path, "str"))
    )
}

/// Whether `written` is text: `String`, or a `&str` of any lifetime.
fn is_text(written: &syn::Type) -> bool {
    match written {
        syn::Type::Path(path) => is_named(path, "String"),
        syn::Type::Reference(reference) => {
            reference.mutability.is_none()
                && matches!(&*reference.elem, syn::Type::Path(path) if is_named(path, "str"))
        }
        _ => false,
    }
}

/// Whether `segment` is an `Option` of text.
fn is_optional_text(segment: &syn::PathSegment) -> bool {
    let syn::PathArguments::AngleBracketed(arguments) = &segment.arguments else {
        return false;
    };
    segment.ident == "Option"
        && arguments.args.len() == 1
        && arguments
            .args
            .iter()
            .all(|argument| matches!(argument, syn::GenericArgument::Type(inner) if is_text(inner)))
}

/// Whether `written` is text, or an `Option` of text, by its one segment.
fn is_said(written: &syn::Type) -> bool {
    let syn::Type::Path(path) = written else {
        return is_text(written);
    };
    is_text(written)
        || (path.qself.is_none()
            && path.path.segments.len() == 1
            && path.path.segments.iter().all(is_optional_text))
}

/// Whether `signature` takes `self` by value and nothing else.
fn takes_self_alone(signature: &syn::Signature) -> bool {
    signature.inputs.len() == 1
        && signature.receiver().is_some_and(|receiver| {
            receiver.mutability.is_none() && matches!(receiver.kind, syn::ReceiverKind::Value)
        })
}

/// What a finding says of `signature`, where it names a word or a text
/// under another name.
fn misnamed(signature: &syn::Signature) -> Option<String> {
    let name = signature.ident.to_string();
    let syn::ReturnType::Type(_, returned) = &signature.output else {
        return None;
    };
    if WORD.contains(&name.as_str()) && takes_self_alone(signature) && is_static_str(returned) {
        return Some(format!(
            "names a variant's word {name}: call it word, fn word(self) -> &'static str"
        ));
    }
    (SAID.contains(&name.as_str()) && is_said(returned)).then(|| {
        format!(
            "names a value's text {name}: make it the value's Display, call the sentence for \
             the log said, or name what else it makes"
        )
    })
}

/// Whether `token` starts a function: `fn`, and a name after it.
fn starts_function(token: &Token<'_>, next: Option<&Token<'_>>) -> bool {
    matches!(token, Token::Ident(keyword) if keyword == "fn")
        && matches!(next, Some(Token::Ident(_)))
}

/// Every signature in `tokens` the rule judges -- a `fn` named one of
/// [`WORD`] or [`SAID`] -- as the place of its `fn` and its tokens: from the
/// `fn` to its body, its `;` or the next function's `fn` and name, which no
/// signature holds (a function pointer's `fn` is followed by its
/// parameters). So no token is in two signatures, and the work is linear
/// in the file's tokens, however many `fn`s it holds.
fn signatures(tokens: Stream<'_>) -> Vec<((usize, usize), Vec<Token<'_>>)> {
    let mut found = Vec::new();
    for stream in streams(tokens) {
        for (at, token) in stream.iter().enumerate() {
            let named = matches!(
                stream.get(at + 1),
                Some(Token::Ident(name)) if WORD.iter().chain(&SAID).any(|judged| name == judged)
            );
            if !named || !starts_function(token, stream.get(at + 1)) {
                continue;
            }
            let rest = &stream[at + 2..];
            let end = rest
                .iter()
                .enumerate()
                .position(|(within, token)| {
                    is_punct(Some(token), ';')
                        || matches!(token, Token::Group(body) if body.delimiter() == Delimiter::Brace)
                        || starts_function(token, rest.get(within + 1))
                })
                .unwrap_or(rest.len());
            found.push((place(token.span()), stream[at..at + 2 + end].to_vec()));
        }
    }
    found
}

/// Every one of `signatures` ([`signatures`]) that names a word or a text
/// under another name: the place of its `fn`, and what is wrong there.
fn misnamed_in(signatures: Vec<((usize, usize), Vec<Token<'_>>)>) -> Vec<((usize, usize), String)> {
    signatures
        .into_iter()
        .filter_map(|(at, signature)| {
            syn::parse2::<syn::Signature>(flat::rebuilt(signature))
                .ok()
                .as_ref()
                .and_then(misnamed)
                .map(|message| (at, message))
        })
        .collect()
}

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut findings: Vec<Finding> = unread(tree, ID).into_iter().collect();
    for (path, bytes) in tree.under(PLACES) {
        if !is_rust(path) {
            continue;
        }
        let tokens = match lexed(path, bytes, ID) {
            Ok((_, tokens)) => tokens,
            Err(unread) => {
                findings.push(unread);
                continue;
            }
        };
        let judged = signatures(tokens.stream());
        if judged.is_empty() {
            continue;
        }
        // syn's parser, which reads each signature, recurses on every
        // group and prefix: the file is held to the bounds a rule reads
        // within first, and is a finding past them, before it is given one.
        if let Err(unread) = syntax::read(path, bytes, ID) {
            findings.push(unread);
            continue;
        }
        findings.extend(
            misnamed_in(judged)
                .into_iter()
                .map(|((line, column), message)| Finding {
                    path: path.to_owned(),
                    line,
                    column,
                    rule: ID,
                    message,
                }),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::{RULE, misnamed_in, signatures};
    use crate::flat::Tokens;
    use crate::{Finding, Tree};

    /// `source`'s tokens, read flat.
    fn tokens(source: &str) -> Tokens {
        Tokens::lexed(source)
    }

    /// What the rule says of `source`: each finding's line and column, and
    /// its message's first five words.
    fn said(source: &str) -> Vec<(usize, usize, String)> {
        misnamed_in(signatures(tokens(source).stream()))
            .into_iter()
            .map(|((line, column), message)| {
                let head: Vec<&str> = message.split(' ').take(5).collect();
                (line, column, head.join(" "))
            })
            .collect()
    }

    /// Verifies: REQ-CI-45. Technique: partition. Oracle: specification.
    /// Rule 18's two refused forms, each at its `fn`, and each name of
    /// them; a text in each of its forms.
    #[test]
    fn each_other_name_of_a_word_or_a_text_is_found_at_its_fn() {
        assert_eq!(
            said(
                "fn as_str(self) -> &'static str {}\n  fn name(self) -> &'static str;\n\
                 fn shown() -> String {}\nfn described(&self) -> &str {}\n\
                 fn describe<'a>(&'a self) -> Option<String> {}\n\
                 fn shown(self) -> Option<&'a str> {}\n"
            ),
            [
                (1, 1, "names a variant's word as_str:".to_owned()),
                (2, 3, "names a variant's word name:".to_owned()),
                (3, 1, "names a value's text shown:".to_owned()),
                (4, 1, "names a value's text described:".to_owned()),
                (5, 1, "names a value's text describe:".to_owned()),
                (6, 1, "names a value's text shown:".to_owned()),
            ]
        );
    }

    /// Verifies: REQ-CI-45. Technique: boundary. Oracle: specification.
    /// The near misses of each refused form are passed: a receiver by
    /// reference, by `mut` or typed, a parameter more, another lifetime or
    /// a slice, a text by `mut` reference, a path of more segments, an
    /// `Option` of something else and a function that returns nothing.
    #[test]
    fn the_near_misses_of_each_form_are_passed() {
        for source in [
            "fn name(&self) -> &'static str {}",
            "fn as_str(self, x: u8) -> &'static str {}",
            "fn as_str(mut self) -> &'static str {}",
            "fn name(self: Self) -> &'static str {}",
            "fn name(self) -> &'a str {}",
            "fn name(self) -> &'static [u8] {}",
            "fn name(self) -> &'static mut str {}",
            "fn shown(&self) -> &mut str {}",
            "fn shown(&self) -> std::string::String {}",
            "fn shown(&self) -> Option<u8> {}",
            "fn shown(&self) -> Option<String, u8> {}",
            "fn shown(&self) -> Option {}",
            "fn shown(&self) -> std::option::Option<String> {}",
            "fn shown(&self) -> <S as T>::Option<String> {}",
            "fn shown(&self) -> (String) {}",
            "fn shown(&self) -> Option<'a> {}",
            "fn shown(&self) {}",
            "fn said(&self) -> String {}",
            "fn word(self) -> &'static str {}",
        ] {
            assert_eq!(said(source), [], "{source}");
        }
    }

    /// Verifies: REQ-CI-45. Technique: partition. Oracle: specification.
    /// A file the lexer refuses is a finding of its own, and so are no
    /// crates' Rust to read (D8): the rule fails closed.
    #[test]
    fn a_file_the_lexer_refuses_and_nothing_to_read_are_each_a_finding() {
        let found = |name: &str| {
            let breaker = RULE
                .breakers
                .all()
                .iter()
                .find(|breaker| breaker.name == name)
                .expect("the breaker");
            (RULE.check)(&breaker.tree())
        };
        let unlexed = found("a Rust file that does not lex");
        assert_eq!(unlexed.len(), 1, "{unlexed:?}");
        assert!(
            unlexed[0]
                .message
                .starts_with("is no Rust the rule can read"),
            "{}",
            unlexed[0].message
        );
        let nothing = found("no Rust file of the crates to read");
        let paths: Vec<&str> = nothing
            .iter()
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(paths, ["crates/"]);
    }

    /// The rule's findings on a crate whose one file is `source`, and how
    /// long it took to answer.
    fn checked(source: &str) -> (Vec<Finding>, Duration) {
        let mut tree = Tree::new();
        tree.insert("crates/atomos-a/src/lib.rs", source.as_bytes());
        let started = Instant::now();
        let findings = (RULE.check)(&tree);
        (findings, started.elapsed())
    }

    /// Verifies: REQ-CI-45. Technique: boundary. Oracle: specification.
    /// A signature ends at its body, its `;`, the next function's `fn` and
    /// name, or its group's end; a function pointer's `fn`, in its return
    /// type or its generics, is no end; a `fn` named otherwise, or before
    /// no name, starts no signature the rule judges.
    #[test]
    fn a_signature_ends_at_its_body_its_semicolon_or_the_next_function() {
        assert_eq!(
            said("m!(fn shown() -> String fn name(self) -> &'static str)"),
            [
                (1, 4, "names a value's text shown:".to_owned()),
                (1, 25, "names a variant's word name:".to_owned()),
            ]
        );
        assert_eq!(
            said("fn shown<F: Into<fn() -> u8>>() -> String; fn shown() -> fn() -> String {}"),
            [(1, 1, "names a value's text shown:".to_owned())]
        );
        let read =
            tokens("fn name(self) -> X { } fn shown(); fn word(self) fn f() fn (u8) fn describe");
        let lengths: Vec<usize> = signatures(read.stream())
            .into_iter()
            .map(|(_, signature)| signature.len())
            .collect();
        assert_eq!(lengths, [6, 3, 2]);
    }

    /// Verifies: REQ-CI-45. Technique: stress. Oracle: specification.
    /// The work is linear in a file's tokens: 200,000 `fn`s in a row, and
    /// 100,000 judged ones between commas, are each read once, within a
    /// bound a quadratic reading (some 10^10 tokens copied) would not keep.
    #[test]
    fn the_work_is_linear_however_many_fns_a_file_holds() {
        let (findings, took) = checked(&"fn ".repeat(200_000));
        assert_eq!(findings, []);
        assert!(took < Timeout::Answer.duration(), "{took:?}");
        let started = Instant::now();
        let read = tokens(&format!("m!({})", "fn name, ".repeat(100_000)));
        let judged = signatures(read.stream());
        let counted: usize = judged
            .into_iter()
            .map(|(_, signature)| signature.len())
            .sum();
        assert_eq!(counted, 300_000);
        assert!(started.elapsed() < Timeout::Answer.duration());
    }

    /// Verifies: REQ-CI-45. Technique: stress. Oracle: specification.
    /// A judged signature nested 2,000 groups deep, or with 100,000
    /// prefixes in a row, is a finding of the bound it goes past, never a
    /// parser recursing on it; a file `syn` refuses is one too.
    #[test]
    fn a_signature_past_the_bounds_is_a_finding_and_no_recursion() {
        let deep = format!(
            "fn shown{}{} -> String {{}}",
            "(".repeat(2_000),
            ")".repeat(2_000)
        );
        let long = format!("fn shown(text: {}str) -> String {{}}", "&".repeat(100_000));
        for (source, bound) in [
            (deep.as_str(), "groups nested more than 64 deep"),
            (long.as_str(), "more than 512 tokens in a row"),
            (
                "fn shown() -> String {} fn ()",
                "the compiler refuses it too",
            ),
        ] {
            let (findings, took) = checked(source);
            assert_eq!(findings.len(), 1, "{findings:?}");
            assert!(
                findings[0].message.contains(bound),
                "{}",
                findings[0].message
            );
            assert!(took < Timeout::Answer.duration(), "{took:?}");
        }
    }
}
