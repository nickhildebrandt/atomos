// SPDX-License-Identifier: Apache-2.0

//! The tests of the rules of an exposed secret: apart from them so that
//! each file stays one subject's.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use syn::parse::Parser as _;

use super::{
    COMPARED, Reading, SAID, captures, error_types, keeps, named_by, names_an_error, text_made_by,
};
use crate::secrets::{Planted, assert_planted};
use crate::test_code::TestCode;
use crate::{Rule, Tree};

/// What `rule` finds in `tree`: each finding's path, line, column and
/// message.
fn found(rule: &Rule, tree: &Tree) -> Vec<(String, usize, usize, String)> {
    (rule.check)(tree)
        .into_iter()
        .map(|finding| (finding.path, finding.line, finding.column, finding.message))
        .collect()
}

/// A tree of one file, `text` at `path`.
fn one(path: &str, text: &str) -> Tree {
    let mut tree = Tree::new();
    tree.insert(path, text);
    tree
}

/// The breakers of [`COMPARED`], each at the places it plants.
const COMPARED_AT: &[Planted] = &[
    (
        "the drilled form: two codes compared by ==",
        &[(
            "crates/atomos-recovery/src/code.rs",
            3,
            9,
            "an exposed secret is compared by ==, which stops",
        )],
    ),
    (
        "a token compared by != with what a request carries",
        &[(
            "crates/atomos-testkit/src/published.rs",
            2,
            5,
            "an exposed secret is compared by !=, which stops",
        )],
    ),
    (
        "a passphrase compared by eq, and by ne",
        &[
            (
                "crates/atomos-cli/src/admin/mod.rs",
                2,
                36,
                "an exposed secret is compared by eq, which stops",
            ),
            (
                "crates/atomos-cli/src/admin/mod.rs",
                5,
                11,
                "an exposed secret is compared by ne, which stops",
            ),
        ],
    ),
    (
        "a secret compared through a name bound to it, and asserted equal",
        &[
            (
                "crates/atomos-node/src/cluster.rs",
                4,
                5,
                "an exposed secret is compared by assert_ne!, which stops",
            ),
            (
                "crates/atomos-node/src/cluster.rs",
                6,
                5,
                "an exposed secret is compared by ==, which stops",
            ),
        ],
    ),
    (
        "atomos-cryptography's own code",
        &[(
            "crates/atomos-cryptography/src/chap.rs",
            2,
            5,
            "an exposed secret is compared by ==, which stops",
        )],
    ),
    (
        "eq and ne called by their trait's path",
        &[
            (
                "crates/atomos-https/src/proxy.rs",
                2,
                5,
                "an exposed secret is compared by PartialEq::eq, which stops",
            ),
            (
                "crates/atomos-https/src/proxy.rs",
                3,
                12,
                "an exposed secret is compared by std::cmp::PartialEq::ne, which stops",
            ),
        ],
    ),
    (
        "a comparison within a writer the rule of what is said names",
        &[(
            "crates/atomos-cli/src/testing/handing.rs",
            2,
            8,
            "an exposed secret is compared by !=, which stops",
        )],
    ),
    (
        "a product's file that does not parse",
        &[(
            "crates/atomos-node/src/lib.rs",
            0,
            0,
            "is no Rust the rule can read",
        )],
    ),
    (
        "manifests that are no TOML",
        &[
            ("Cargo.toml", 1, 0, "Cargo.toml is no TOML"),
            (
                "crates/atomos-node/Cargo.toml",
                1,
                0,
                "crates/atomos-node/Cargo.toml is no TOML",
            ),
        ],
    ),
];

/// The breakers of [`SAID`], each at the places it plants.
const SAID_AT: &[Planted] = &[
    (
        "the drilled form: the TSIG key in the start's journal line",
        &[(
            "crates/atomos-dyndns/src/main.rs",
            2,
            53,
            "an exposed secret is handed to say!, whose text",
        )],
    ),
    (
        "a name bound to a secret, said as a capture",
        &[(
            "crates/atomos-dyndns/src/main.rs",
            4,
            26,
            "key, bound to an exposed secret, is written into say!'s text",
        )],
    ),
    (
        "a secret read as text and trimmed, handed to anyhow and to write",
        &[
            (
                "crates/atomos-feeds/src/fed.rs",
                3,
                27,
                "an exposed secret is handed to writeln!, whose text",
            ),
            (
                "crates/atomos-feeds/src/fed.rs",
                4,
                17,
                "key, bound to an exposed secret, is written into anyhow!'s text",
            ),
        ],
    ),
    (
        "a secret carried into an error, by a literal and by a call",
        &[
            (
                "crates/atomos-feeds/src/feed.rs",
                2,
                35,
                "an exposed secret is carried into the error std::io::Error::other, whose",
            ),
            (
                "crates/atomos-feeds/src/feed.rs",
                3,
                27,
                "an exposed secret is carried into the error Error::Refused, whose",
            ),
        ],
    ),
    (
        "errors the tree declares by a derive and by an impl, whatever their names",
        &[
            (
                "crates/atomos-dyndns/src/tsig.rs",
                7,
                27,
                "an exposed secret is carried into the error Unkeyed::Short, whose",
            ),
            (
                "crates/atomos-keyring/src/refusal.rs",
                5,
                20,
                "an exposed secret is carried into the error Refusal::Wrong, whose",
            ),
        ],
    ),
    (
        "an error atomos-error's macro declares, whatever its name",
        &[(
            "crates/atomos-dyndns/src/tsig.rs",
            9,
            27,
            "an exposed secret is carried into the error Unkeyed::Short, whose",
        )],
    ),
    (
        "errors built by Self within their own impls",
        &[
            (
                "crates/atomos-dyndns/src/tsig.rs",
                8,
                28,
                "an exposed secret is carried into the error Self::Short, whose",
            ),
            (
                "crates/atomos-keyring/src/error.rs",
                4,
                23,
                "an exposed secret is carried into the error Self::Refused, whose",
            ),
        ],
    ),
    (
        "a text a format! makes for the bytes crate's Bytes, which keeps nothing",
        &[(
            "crates/atomos-quic/src/frame.rs",
            2,
            31,
            "an exposed secret is handed to format!, whose text",
        )],
    ),
    (
        "a hand-written Debug that prints the secret",
        &[(
            "crates/atomos-clipboard-history/src/keeping.rs",
            3,
            41,
            "an exposed secret is handed to write!, whose text",
        )],
    ),
    (
        "the journal's own forms: say! to the journal, and event!",
        &[
            (
                "crates/atomos-dyndns/src/main.rs",
                2,
                44,
                "an exposed secret is handed to say!, whose text",
            ),
            (
                "crates/atomos-dyndns/src/main.rs",
                3,
                59,
                "an exposed secret is handed to event!, whose text",
            ),
        ],
    ),
    (
        "a name a let-else binds to a secret read as text",
        &[(
            "crates/atomos-feeds/src/token.rs",
            3,
            11,
            "text, bound to an exposed secret, is written into bail!'s text",
        )],
    ),
    (
        "a secret asserted equal, which a failing assertion prints, in a crate without \
         atomos-cryptography",
        &[(
            "crates/atomos-tui/src/lib.rs",
            2,
            16,
            "an exposed secret is handed to assert_eq!, whose text",
        )],
    ),
    (
        "a product's file that does not parse",
        &[(
            "crates/atomos-dyndns/src/main.rs",
            0,
            0,
            "is no Rust the rule can read",
        )],
    ),
    (
        "a named writer its file no longer defines",
        &[(
            "crates/atomos-cli/src/testing/handing.rs",
            0,
            0,
            "is named in the rule's list of writers for its function lent, which",
        )],
    ),
];

#[test]
fn each_breaker_is_found_at_each_place_it_plants_for_what_it_breaks() {
    assert_planted(&COMPARED, COMPARED_AT);
    assert_planted(&SAID, SAID_AT);
}

#[test]
fn a_finding_names_its_place_and_what_to_do() {
    let said = |rule: &Rule| -> String {
        (rule.check)(&rule.breakers[0].tree())
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(
        said(&COMPARED),
        "crates/atomos-recovery/src/code.rs:3:9: an exposed secret is compared by ==, which \
         stops at the first byte that differs and so tells by its time how much of a guess was \
         right; compare two secrets by atomos_cryptography::secret::equal_held, and a secret \
         against bytes by secret::equal, in a time that depends on their length alone \
         (C-SECRET-2, \u{a7}5d.56)"
    );
    assert_eq!(
        said(&SAID),
        "crates/atomos-dyndns/src/main.rs:2:53: an exposed secret is handed to say!, whose text \
         a log, a message or a person reads; say what it is -- its kind, its name, its length \
         -- and never its value; a writer that renders it for its consumer is named in the \
         rule's list with its reason (C-SECRET-3, \u{a7}5d.57)"
    );
}

#[test]
fn an_exposed_secret_is_the_call_through_what_keeps_its_bytes_alone() {
    // Equivalence classes of the reading: the call, each way that keeps
    // its bytes, and a name bound to it; against a length, a value made
    // of it by any other call, and names bound to none.
    let errors = BTreeSet::new();
    let mut reading = Reading::new("crates/atomos-a/src/lib.rs", &errors);
    reading.innermost.insert("key".to_owned(), true);
    reading.innermost.insert("other".to_owned(), false);
    let exposed = |text: &str| -> bool {
        let expression: syn::Expr = syn::parse_str(text).expect("an expression");
        reading.exposed(&expression)
    };
    for text in [
        "s.expose_secret()",
        "s.expose_secret_mut()",
        "&s.expose_secret()",
        "*s.expose_secret()",
        "(s.expose_secret())",
        "s.expose_secret()?",
        "s.expose_secret().as_bytes()",
        "s.expose_secret().as_ref()",
        "s.expose_secret().as_slice()",
        "s.expose_secret().as_str()",
        "s.expose_secret().clone()",
        "s.expose_secret().context(\"x\")",
        "s.expose_secret().map_err(|_| x)",
        "s.expose_secret().to_owned()",
        "s.expose_secret().to_string()",
        "s.expose_secret().to_vec()",
        "s.expose_secret().trim()",
        "s.expose_secret().trim_end()",
        "s.expose_secret().trim_start()",
        "s.expose_secret().with_context(|| x)",
        "{ s.expose_secret() }",
        "std::str::from_utf8(s.expose_secret())",
        "String::from_utf8_lossy(s.expose_secret())",
        "key",
        "key.trim()",
        "Some(s.expose_secret())",
        "Ok(key)",
        "given.as_ref().map(SecretString::expose_secret)",
        "given.map(|given| given.expose_secret().trim())",
    ] {
        assert!(exposed(text), "{text}");
    }
    for text in [
        "s.expose_secret().len()",
        "!s.expose_secret()",
        "s.expose_secret()[0]",
        "s.expose_secret()[..16]",
        "&s.expose_secret()[1..]",
        "{ s.expose_secret(); }",
        "{}",
        "f(s.expose_secret())",
        "std::str::from_utf8(s.expose_secret(), x)",
        "(f)(s.expose_secret())",
        "s.secret",
        "other",
        "unbound",
        "a::key",
        "1",
        "Some(s.expose_secret(), 1)",
        "Err(key)",
        "given.map(SecretString::len)",
        "given.map(|given| given.len())",
        "given.map(convert)",
        "given.map(made())",
        "given.and_then(SecretString::expose_secret)",
    ] {
        assert!(!exposed(text), "{text}");
    }
    // A group no delimiter shows, as a macro's expansion makes one.
    let inner: TokenStream = "s.expose_secret()".parse().expect("tokens");
    let grouped = TokenStream::from(TokenTree::Group(Group::new(Delimiter::None, inner)));
    let expression = syn::Expr::parse_without_eager_brace
        .parse2(grouped)
        .expect("an expression");
    assert!(matches!(expression, syn::Expr::Group(_)));
    assert!(reading.exposed(&expression));
}

#[test]
fn a_name_is_bound_to_a_secret_in_its_block_until_it_is_bound_again() {
    let text = "fn f(s: &SecretString) {\n\
                \x20   let typed: &str = s.expose_secret();\n\
                \x20   say!(\"{}\", typed);\n\
                \x20   let (pair, _) = (s.expose_secret(), 1);\n\
                \x20   let (other, _): (&str, u8) = (s.expose_secret(), 1);\n\
                \x20   say!(\"{} {}\", pair, other);\n\
                \x20   let unset;\n\
                \x20   unset = 1;\n\
                \x20   let Some(_) = s.expose_secret().get(0..1) else { say!(\"{}\", s.expose_secret()); return; };\n\
                \x20   while let Some(typed) = next() { say!(\"{}\", typed); }\n\
                \x20   for typed in list() { say!(\"{}\", typed); }\n\
                \x20   if let Some(typed) = next() { say!(\"{typed}\"); } else { say!(\"{typed}\"); }\n\
                \x20   fn inner() { say!(\"{}\", typed); }\n\
                \x20   m!(typed typed);\n\
                \x20   (f)(typed);\n\
                \x20   let point = Point { x: typed.len() };\n\
                \x20   format!(\"{k}\", k = s.expose_secret());\n\
                \x20   SecretString::from(s.expose_secret().to_owned());\n\
                \x20   Ok(format!(\"{}\", typed));\n\
                \x20   match next() { Some(typed) if typed.is_empty() => say!(\"{typed}\"), _ => {} }\n\
                }\n\
                trait T {\n\
                \x20   fn said(&self, s: &SecretString) { say!(\"{}\", s.expose_secret()); }\n\
                \x20   fn bare(&self);\n\
                \x20   #[test]\n\
                \x20   fn tested(s: &SecretString) { say!(\"{}\", s.expose_secret()); }\n\
                }\n\
                impl T for U {\n\
                \x20   #[cfg(test)]\n\
                \x20   fn helper(s: &SecretString) { say!(\"{}\", s.expose_secret()); }\n\
                }\n";
    let found = found(&SAID, &one("crates/atomos-a/src/lib.rs", text));
    let lines: Vec<usize> = found.iter().map(|finding| finding.1).collect();
    // The typed binding said, the secret said where a let-else diverges,
    // the typed binding said in an else's block, where no `if let` binds
    // it anew, a named argument, a format made for no secret's type, and
    // a trait's default method; never the tuple's names, the loops', an
    // `if let`'s, a guarded arm's, an inner function's, a macro of tokens
    // no expression reads, a test's or a test function's.
    assert_eq!(lines, [3, 9, 12, 17, 19, 23], "{found:?}");
}

#[test]
fn a_macro_that_makes_text_of_arguments_no_reading_takes_is_said() {
    let text = "fn f(s: &SecretString) {\n\
                \x20   say!(to journal);\n\
                \x20   vec![s.expose_secret(); 2];\n\
                \x20   m!(=> s.expose_secret());\n\
                }\n";
    let found = found(&SAID, &one("crates/atomos-a/src/lib.rs", text));
    let places: Vec<(usize, usize)> = found.iter().map(|finding| (finding.1, finding.2)).collect();
    assert_eq!(places, [(2, 5)], "{found:?}");
    assert!(
        found.iter().all(|finding| finding
            .3
            .starts_with("the arguments of say!, a macro that makes text, are no expressions")),
        "{found:?}"
    );
}

#[test]
fn a_pattern_names_what_it_binds_where_it_is_the_name_or_a_carrier_of_it() {
    let named = |pattern: &str| -> Option<String> {
        let arm: syn::Arm = syn::parse_str(&format!("{pattern} => ()")).expect("an arm");
        named_by(&arm.pat).map(ToString::to_string)
    };
    for pattern in [
        "text",
        "mut text",
        "Ok(text)",
        "Some(&text)",
        "&mut text",
        "(text)",
        "Some(text) if text.is_empty()",
        "std::result::Result::Ok(text)",
    ] {
        assert_eq!(named(pattern).as_deref(), Some("text"), "{pattern}");
    }
    for pattern in [
        "_",
        "text @ Some(_)",
        "Err(text)",
        "Some(text, other)",
        "(text, other)",
        "Entry::Secret(text)",
        "[text]",
    ] {
        assert_eq!(named(pattern), None, "{pattern}");
    }
}

#[test]
fn captures_are_the_names_a_format_string_writes_in_place() {
    assert_eq!(
        captures("{a} {{b}} {0} {} {c:?} {_d:>8} { e } {f"),
        ["_d", "a", "c"]
    );
    assert_eq!(captures("no braces"), Vec::<String>::new());
}

#[test]
fn a_macro_makes_text_by_its_name_after_its_destination_condition_or_operands() {
    for (name, before) in [
        ("format", Some(0)),
        ("write", Some(1)),
        ("ensure", Some(1)),
        ("assert", Some(1)),
        ("assert_eq", Some(0)),
        ("event", Some(2)),
        ("say", Some(0)),
        ("journal", Some(0)),
        ("warn", Some(0)),
        ("event_log", Some(0)),
        ("vec", None),
        ("matches", None),
    ] {
        assert_eq!(text_made_by(name), before, "{name}");
    }
}

#[test]
fn the_tree_s_errors_are_the_types_its_product_derives_or_implements_error_for() {
    let mut tree = Tree::new();
    tree.insert(
        "crates/atomos-a/src/lib.rs",
        "#[derive(Debug, Error)]\nstruct Unread;\n#[derive(thiserror::Error)]\nenum Unkeyed {}\n\
         impl core::error::Error for Refusal<T> {}\nimpl Error for &Borrowed {}\n\
         impl std::fmt::Display for Shown {}\n#[derive(Debug)]\nstruct Plain;\n\
         fn f() { #[derive(Error)] struct Inner; }\n\
         #[cfg(test)]\nmod tests { #[derive(Error)] struct Tested; }\n",
    );
    tree.insert(
        "crates/atomos-a/tests/t.rs",
        "#[derive(Error)] struct Outside;",
    );
    tree.insert("crates/atomos-b/src/lib.rs", "fn f( { Error");
    tree.insert(
        "crates/atomos-c/src/lib.rs",
        "#[derive(Debug)] struct Wordless;",
    );
    let errors = error_types(&tree, &TestCode::of(&tree));
    assert_eq!(
        errors.into_iter().collect::<Vec<_>>(),
        ["Inner", "Refusal", "Unkeyed", "Unread"]
    );
}

#[test]
fn a_secret_s_text_keeps_a_text_made_for_it_and_an_error_is_named_by_its_type() {
    let function = |text: &str| -> syn::Expr { syn::parse_str(text).expect("an expression") };
    for text in ["SecretString::from", "atomos_secret::SecretString::from"] {
        assert!(keeps(&function(text)), "{text}");
    }
    for text in [
        "String::from",
        "from",
        "SecretString::copied",
        "SecretString::new",
        "Bytes::from",
        "bytes::Bytes::from",
        "atomos_secret::Bytes::from",
        "SecretBox::new",
        "atomos_secret::SecretBox::new",
        "other::SecretString::from",
        "(f)",
    ] {
        assert!(!keeps(&function(text)), "{text}");
    }
    let path = |text: &str| -> syn::Path { syn::parse_str(text).expect("a path") };
    let errors = BTreeSet::from(["Unkeyed".to_owned(), "Refusal".to_owned()]);
    for text in [
        "Error::Refused",
        "std::io::Error::other",
        "ParseError",
        "anyhow::Error::msg",
        "Unkeyed::Short",
        "crate::tsig::Unkeyed",
        "Refusal::Wrong",
    ] {
        assert!(names_an_error(&path(text), &errors, None), "{text}");
    }
    for (text, implementing) in [
        ("Self::Short", "Unkeyed"),
        ("Self", "Unkeyed"),
        ("Self::Refused", "Error"),
        ("Self::other", "ParseError"),
    ] {
        assert!(
            names_an_error(&path(text), &errors, Some(implementing)),
            "{text} in {implementing}"
        );
    }
    for (text, implementing) in [
        ("Self::Wrong", Some("Shown")),
        ("Self::Wrong", None),
        ("Shown::Wrong", Some("Unkeyed")),
    ] {
        assert!(
            !names_an_error(&path(text), &errors, implementing),
            "{text} in {implementing:?}"
        );
    }
    for text in [
        "ErrorKind::Other",
        "Ok",
        "Point",
        "Unkeyedness",
        "Shown::Wrong",
    ] {
        assert!(!names_an_error(&path(text), &errors, None), "{text}");
    }
}
