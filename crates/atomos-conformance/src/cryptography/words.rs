// SPDX-License-Identifier: Apache-2.0

//! A Rust file as the cryptography audit reads it: its words -- each
//! identifier, `::`, and every other mark, bracket and brace, without its
//! comments, literals and a lifetime's quote -- each with its line, and what
//! the audit asks of them: where a crate is named, which code is a test's,
//! and what a public declaration hands on.
//!
//! The words are the crate's one lexer's ([`crate::syntax`]), flattened: a
//! group is its opening, its words and its closing. What the compiler
//! cannot read, no word of it is read either; the audit says so of the file
//! rather than pass it.

use std::collections::BTreeSet;
use std::iter::Peekable;

use crate::flat::{Delimiter, Iter, Spacing, Stream, Token};

/// A group still open in the walk of [`Words::flatten`]: its tokens still to
/// read, and its closing with its line -- none for the file's own.
type Open<'a> = (Peekable<Iter<'a>>, Option<(&'static str, usize)>);

/// The words of a Rust source, and the line of each, from one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Words {
    /// Each word, in order.
    pub words: Vec<String>,
    /// The line each is on.
    pub lines: Vec<usize>,
}

impl Words {
    /// The words of `tokens`, as the compiler's lexer reads them.
    pub(crate) fn of(tokens: Stream<'_>) -> Self {
        let mut words = Self::default();
        words.flatten(tokens);
        words
    }

    /// `tokens` appended, each group as its opening, its words and its
    /// closing; two `:` that touch as one `::`. The groups still open are a
    /// stack of the walk's own, not calls: no depth of nesting a file has
    /// overflows the thread's stack.
    fn flatten(&mut self, tokens: Stream<'_>) {
        let mut open: Vec<Open<'_>> = vec![(tokens.into_iter().peekable(), None)];
        while let Some((tokens, _)) = open.last_mut() {
            let Some(token) = tokens.next() else {
                if let Some((_, Some((close, line)))) = open.pop() {
                    self.push(close, line);
                }
                continue;
            };
            let line = token.span().start().line;
            match token {
                Token::Group(group) => {
                    let (opening, closing) = match group.delimiter() {
                        Delimiter::Parenthesis => ("(", ")"),
                        Delimiter::Bracket => ("[", "]"),
                        Delimiter::Brace => ("{", "}"),
                        Delimiter::None => ("", ""),
                    };
                    if !opening.is_empty() {
                        self.push(opening, group.span_open().start().line);
                    }
                    let closed =
                        (!closing.is_empty()).then(|| (closing, group.span_close().start().line));
                    open.push((group.stream().into_iter().peekable(), closed));
                }
                Token::Ident(ident) => {
                    let text = ident.as_str();
                    self.push(text.strip_prefix("r#").unwrap_or(text), line);
                }
                Token::Punct(punct) => match punct.as_char() {
                    // A lifetime's quote: its name follows as a word.
                    '\'' => {}
                    ':' if punct.spacing() == Spacing::Joint
                        && matches!(tokens.peek(), Some(Token::Punct(next)) if next.as_char() == ':') =>
                    {
                        tokens.next();
                        self.push("::", line);
                    }
                    mark => self.push(&mark.to_string(), line),
                },
                Token::Literal(_) => {}
            }
        }
    }

    /// `word`, on `line`, appended.
    fn push(&mut self, word: &str, line: usize) {
        self.words.push(word.to_owned());
        self.lines.push(line);
    }
}

/// The word at `at`, or the empty word past either end.
fn at(words: &[String], at: usize) -> &str {
    words.get(at).map_or("", String::as_str)
}

/// Whether `word` is an identifier: a letter or `_`, then letters, digits
/// and `_`.
pub(crate) fn is_identifier(word: &str) -> bool {
    let mut characters = word.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|rest| rest.is_ascii_alphanumeric() || rest == '_')
}

/// The index past the item that begins at `start`: its `;`, or the `}`
/// that closes its first brace, whichever comes first outside brackets.
fn closing(words: &[String], start: usize) -> usize {
    let mut depth = 0_i64;
    let mut index = start;
    while index < words.len() {
        match words[index].as_str() {
            "(" | "[" => depth += 1,
            ")" | "]" => depth -= 1,
            ";" if depth == 0 => return index + 1,
            "{" if depth == 0 => {
                let mut braces = 0_i64;
                while index < words.len() {
                    braces += match words[index].as_str() {
                        "{" => 1,
                        "}" => -1,
                        _ => 0,
                    };
                    index += 1;
                    if braces == 0 {
                        return index;
                    }
                }
                return index;
            }
            _ => {}
        }
        index += 1;
    }
    index
}

/// The attribute at `start` (`#[..]` or `#![..]`): whether it is inner,
/// the range of its words inside the brackets, and the index past it; none
/// where no attribute begins there.
fn attribute(words: &[String], start: usize) -> Option<(bool, std::ops::Range<usize>, usize)> {
    if at(words, start) != "#" {
        return None;
    }
    let inner = at(words, start + 1) == "!";
    let open = if inner { start + 2 } else { start + 1 };
    if at(words, open) != "[" {
        return None;
    }
    let mut depth = 0_i64;
    let mut stop = open;
    while stop < words.len() {
        depth += match words[stop].as_str() {
            "[" => 1,
            "]" => -1,
            _ => 0,
        };
        stop += 1;
        if depth == 0 {
            break;
        }
    }
    // Brackets that never close: their words to the end, as far as any.
    Some((inner, open + 1..(stop - 1).max(open + 1), stop))
}

/// Whether an attribute's words make its item test code: `test`, or a
/// `cfg` that asks for `test` and negates nothing.
fn testing(inside: &[String]) -> bool {
    inside == ["test"]
        || (inside.first().is_some_and(|first| first == "cfg")
            && inside.iter().any(|word| word == "test")
            && !inside.iter().any(|word| word == "not"))
}

/// Which words of a file are test code, a flag each; whether the whole
/// file is (`#![cfg(test)]`); and the modules it declares without a body,
/// each with whether its declaration is test code: files of their own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scopes {
    /// Whether each word is test code.
    pub test: Vec<bool>,
    /// Whether the whole file is.
    pub whole: bool,
    /// Each module declared by `mod name;`, and whether as test code.
    pub declared: Vec<(String, bool)>,
}

/// The [`Scopes`] of `words`.
pub(crate) fn scopes(words: &[String]) -> Scopes {
    let mut test = vec![false; words.len()];
    let mut whole = false;
    let mut declared = Vec::new();
    let mut index = 0;
    while index < words.len() {
        let Some((inner, inside, past)) = attribute(words, index) else {
            if words[index] == "mod" && at(words, index + 2) == ";" {
                declared.push((at(words, index + 1).to_owned(), test[index]));
            }
            index += 1;
            continue;
        };
        if !testing(&words[inside]) {
            index = past;
            continue;
        }
        if inner {
            whole = true;
            index = past;
            continue;
        }
        let mut item = past;
        while let Some((_, _, more)) = attribute(words, item) {
            item = more;
        }
        let stop = closing(words, item);
        for flag in &mut test[index..stop] {
            *flag = true;
        }
        if at(words, item) == "mod" && at(words, item + 2) == ";" {
            declared.push((at(words, item + 1).to_owned(), true));
        } else if let Some(offset) = words[item..words.len().min(item + 3)]
            .iter()
            .position(|word| word == "mod")
        {
            // A module with a body, `pub(crate) mod x;` among them.
            let name = item + offset + 1;
            if at(words, name + 1) == ";" {
                declared.push((at(words, name).to_owned(), true));
            }
        }
        index = stop;
    }
    Scopes {
        test,
        whole,
        declared,
    }
}

/// The keywords a path from the root can follow: `use ::openssl` and the
/// like.
const KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "dyn", "else", "enum", "fn", "for", "if", "impl",
    "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "static", "struct",
    "trait", "type", "unsafe", "use", "where", "while",
];

/// Whether the identifier at `index` begins a path from the crate graph's
/// root: not the tail of `a::b`, `crate::b` or `<T>::b`.
fn rooted(words: &[String], index: usize) -> bool {
    if index > 0 && words[index - 1] == "::" {
        let before = if index >= 2 {
            words[index - 2].as_str()
        } else {
            ""
        };
        return KEYWORDS.contains(&before) || !(is_identifier(before) || before == ">");
    }
    true
}

/// The indices at which one of the crates `names` is named: a rooted path
/// into it (`openssl::`, `::openssl::`), a `use` of it, alone or in a group
/// (`use openssl;`, `use {openssl, x}`), or `extern crate`.
pub(crate) fn namings(words: &[String], names: &BTreeSet<String>) -> Vec<usize> {
    let mut found = Vec::new();
    let mut in_use = false;
    for (index, word) in words.iter().enumerate() {
        if word == "use" {
            in_use = true;
        } else if word == ";" {
            in_use = false;
        }
        if !names.contains(word) || !rooted(words, index) {
            continue;
        }
        let following = at(words, index + 1);
        let mut before = if index > 0 {
            words[index - 1].as_str()
        } else {
            ""
        };
        if before == "::" && index >= 2 {
            before = &words[index - 2];
        }
        if following == "::"
            || (in_use && ["use", "{", ","].contains(&before))
            || (before == "crate" && index >= 2 && words[index - 2] == "extern")
        {
            found.push(index);
        }
    }
    found
}

/// The names a file binds from the crates `names` by `use`: each leaf, or
/// its alias. A glob binds nothing that can be followed.
fn imported(words: &[String], names: &BTreeSet<String>) -> BTreeSet<String> {
    let mut bound = BTreeSet::new();
    let mut index = 0;
    while index < words.len() {
        if words[index] != "use" {
            index += 1;
            continue;
        }
        let stop = words[index..]
            .iter()
            .position(|word| word == ";")
            .map_or(words.len(), |offset| index + offset);
        let mut statement = &words[index + 1..stop];
        if statement.first().is_some_and(|first| first == "::") {
            statement = &statement[1..];
        }
        if statement.first().is_some_and(|first| names.contains(first)) {
            for (place, word) in statement.iter().enumerate() {
                let ahead = at(statement, place + 1);
                if word == "as" && is_identifier(ahead) {
                    bound.insert(ahead.to_owned());
                } else if is_identifier(word)
                    && [",", "}", ""].contains(&ahead)
                    && (place == 0 || statement[place - 1] != "as")
                    && word != "self"
                {
                    bound.insert(word.clone());
                }
            }
        }
        index = stop + 1;
    }
    bound
}

/// The range of the words of the public declaration at `start` (`pub` not
/// followed by a restriction) that a dependent sees: an enum's or a
/// trait's whole body, every part of which is as public as it is; a
/// struct's head, whose public fields say `pub` of their own; a function's
/// signature; a type's, a constant's or a `use`'s whole; a field's type.
fn declaration(words: &[String], start: usize) -> std::ops::Range<usize> {
    let mut kind_at = start + 1;
    while kind_at + 1 < words.len()
        && ["const", "unsafe", "async", "extern"].contains(&words[kind_at].as_str())
    {
        if words[kind_at] == "const" && words[kind_at + 1] != "fn" {
            break;
        }
        kind_at += 1;
    }
    let kind = at(words, kind_at);
    if kind == "enum" || kind == "trait" {
        return start..closing(words, start);
    }
    if kind == "mod" {
        return start..start;
    }
    let ends: &[&str] = match kind {
        "struct" => &["(", "{", ";"],
        "union" => &["{"],
        "fn" => &["{", ";"],
        "use" | "type" | "static" | "const" => &[";"],
        _ => &[",", "}"],
    };
    let mut depth = 0_i64;
    let mut stop = start;
    while stop < words.len() {
        let word = words[stop].as_str();
        if depth == 0 && ends.contains(&word) {
            break;
        }
        match word {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                depth -= 1;
                if depth < 0 {
                    break;
                }
            }
            _ => {}
        }
        stop += 1;
    }
    start..stop
}

/// The indices of the `pub` of each public declaration of code that names
/// a type of the crates `names`, by a path into one or by a name imported
/// from one.
pub(crate) fn exposures(words: &[String], test: &[bool], names: &BTreeSet<String>) -> Vec<usize> {
    let bound = imported(words, names);
    let mut found = Vec::new();
    for (index, word) in words.iter().enumerate() {
        if word != "pub" || test[index] || at(words, index + 1) == "(" {
            continue;
        }
        let declared = &words[declaration(words, index)];
        if !namings(declared, names).is_empty() || declared.iter().any(|word| bound.contains(word))
        {
            found.push(index);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Words, exposures, is_identifier, namings, scopes};

    /// The words of `text`, which lexes.
    fn words(text: &str) -> Words {
        let read = crate::flat::Tokens::lexed(text);
        Words::of(read.stream())
    }

    /// The set of `names`.
    fn named(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A text, the crates depended on, and whether the text names one of
    /// them: the Python audit's fixed cases, each a way a path is written.
    const NAMED: &[(&str, &[&str], bool)] = &[
        ("use openssl::sha::Sha256;", &["openssl"], true),
        ("let x = openssl::sha::sha256(&b);", &["openssl"], true),
        ("    use openssl;", &["openssl"], true),
        ("use ::openssl::rand;", &["openssl"], true),
        ("let d = ::openssl::sha::sha1(b);", &["openssl"], true),
        ("use {std::io, openssl};", &["openssl"], true),
        (
            "use std::{io, x}; use {openssl::sha, y};",
            &["openssl"],
            true,
        ),
        ("extern crate openssl_sys;", &["openssl_sys"], true),
        (
            "use chacha20poly1305::XChaCha20Poly1305;",
            &["chacha20poly1305"],
            true,
        ),
        ("let s = ssl::sha::sha1(b);", &["ssl"], true),
        (
            "atomos_testkit::openssl::Server::start()",
            &["openssl"],
            false,
        ),
        ("let digest = digest::content(bytes);", &["openssl"], false),
        (
            "Command::new(\"openssl\").args([\"s_server\"])",
            &["openssl"],
            false,
        ),
        ("let text = \"use openssl::sha;\";", &["openssl"], false),
        ("// openssl::sha::sha1 in a comment", &["openssl"], false),
        (
            "/* openssl::sha /* nested */ openssl:: */",
            &["openssl"],
            false,
        ),
        ("let raw = r#\"openssl::x\"#;", &["openssl"], false),
        (
            "let c = 'o'; let l: &'a openssl_x = y;",
            &["openssl"],
            false,
        ),
        ("my_openssl::thing()", &["openssl"], false),
        ("crate::openssl::thing()", &["openssl"], false),
        ("<T as X>::openssl::thing()", &["openssl"], false),
        ("use openssl_probe::init;", &["openssl"], false),
        // Beyond the Python's cases: a raw identifier is its name, a
        // keyword before `::` roots the path, and a lifetime is no name.
        ("let x = r#openssl::f();", &["openssl"], true),
        ("fn f() -> impl ::openssl::X {}", &["openssl"], true),
        ("struct S<'openssl>(&'openssl u8);", &["openssl"], false),
    ];

    /// Verifies: REQ-CI-39. Technique: boundary. Oracle: specification.
    /// Groups nested far deeper than the thread's stack would
    /// hold a call each for are read whole, each opening and each closing a
    /// word.
    #[test]
    fn groups_nested_however_deep_are_read_without_the_stack() {
        let depth = 50_000;
        let text = format!("{}x{}", "([{".repeat(depth), "}])".repeat(depth));
        let read = words(&text);
        assert_eq!(read.words.len(), 6 * depth + 1);
        assert_eq!(read.words[..3], ["(", "[", "{"]);
        assert_eq!(read.words[3 * depth], "x");
        assert_eq!(read.words[6 * depth], ")");
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// A crate is named by a rooted path, a `use` alone or in a group, or
    /// `extern crate`, and by nothing else: a literal, a comment, another
    /// crate's module of that name, a tail of a path, a longer identifier.
    #[test]
    fn a_crate_is_named_by_a_rooted_path_a_use_or_extern_crate_alone() {
        for (text, names, wanted) in NAMED {
            let read = words(text);
            assert_eq!(
                !namings(&read.words, &named(names)).is_empty(),
                *wanted,
                "{text}: {:?}",
                read.words
            );
        }
    }

    /// A source, and the lines of its namings of `openssl`, each with
    /// whether it is test code: the Python audit's fixed cases.
    const SCOPED: &[(&str, &[(usize, bool)])] = &[
        (
            "fn a() { openssl::x(); }\n#[cfg(test)]\nmod tests {\n    fn b() { openssl::y(); }\n}\n\
             fn c() { openssl::z(); }\n",
            &[(1, false), (4, true), (6, false)],
        ),
        (
            "#[test]\nfn t() { openssl::x(); }\nfn u() { openssl::y(); }\n",
            &[(2, true), (3, false)],
        ),
        (
            "#[cfg(all(test, unix))]\nuse openssl::x;\nuse openssl::y;\n",
            &[(2, true), (3, false)],
        ),
        ("#[cfg(not(test))]\nuse openssl::x;\n", &[(2, false)]),
        ("#![cfg(test)]\nuse openssl::x;\n", &[(2, true)]),
        // An attribute after the test's own, and a documented item.
        (
            "/// A test.\n#[cfg(test)]\n#[must_use]\nfn t() { openssl::x(); }\n\
             #[inline]\nfn u() { openssl::y(); }\n",
            &[(4, true), (6, false)],
        ),
    ];

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// A naming is test code inside an item `#[test]` or a `cfg` asking for
    /// `test` without a `not` marks, or in a file that is all test code.
    #[test]
    fn a_naming_is_test_code_where_a_test_attribute_or_a_condition_on_test_marks_it() {
        for (text, wanted) in SCOPED {
            let read = words(text);
            let scoped = scopes(&read.words);
            let got: Vec<(usize, bool)> = namings(&read.words, &named(&["openssl"]))
                .into_iter()
                .map(|index| (read.lines[index], scoped.whole || scoped.test[index]))
                .collect();
            assert_eq!(got, *wanted, "{text}");
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// Every module declared without a body is a file of its own, as test
    /// code where its declaration is: `mod x;` alone, after a test's
    /// attribute, with a visibility, and a module with a body is none.
    #[test]
    fn modules_declared_without_a_body_are_files_with_their_scope() {
        let read = words(
            "mod plain;\n#[cfg(test)]\nmod tests;\n#[cfg(test)]\npub mod shown;\n\
             #[cfg(test)]\npub(crate) mod narrow;\n#[cfg(test)]\nmod inline { fn f() {} }\n\
             #[test]\nfn t() {}\n",
        );
        let scoped = scopes(&read.words);
        assert!(!scoped.whole);
        assert_eq!(
            scoped.declared,
            [
                ("plain".to_owned(), false),
                ("tests".to_owned(), true),
                ("shown".to_owned(), true),
            ]
        );
        // `pub(crate) mod narrow;`: its `mod` is past the third word of the
        // item, so the module is test code but not declared, as the Python
        // read it.
        let narrow = read
            .words
            .iter()
            .position(|word| word == "narrow")
            .expect("there");
        assert!(scoped.test[narrow]);
    }

    /// A source, and the lines at which its public API names an `openssl`
    /// type: the Python audit's fixed cases.
    const EXPOSED: &[(&str, &[usize])] = &[
        (
            "use openssl::x509::X509;\npub struct Met {\n    pub chain: Vec<X509>,\n}\n",
            &[3],
        ),
        (
            "pub struct E {\n    pub why: openssl::error::ErrorStack,\n}\n",
            &[2],
        ),
        (
            "pub enum Error {\n    Unmade { why: openssl::error::ErrorStack },\n}\n",
            &[1],
        ),
        ("pub use openssl;\n", &[1]),
        (
            "use openssl::ssl::SslVersion as V;\npub fn oldest() -> V { V::TLS1_2 }\n",
            &[2],
        ),
        (
            "use openssl::x509::X509;\npub(crate) fn f(x: X509) {}\nfn g() -> X509 {}\n",
            &[],
        ),
        (
            "use openssl::x509::X509;\npub struct S(X509);\npub fn new() -> S { S(x()) }\n",
            &[],
        ),
        (
            "pub const NAME: &str = \"x\";\npub const fn f() -> openssl::V {}\n",
            &[2],
        ),
        (
            "use openssl::ssl::SslVersion;\npub const OLDEST: SslVersion = SslVersion::TLS1_2;\n",
            &[2],
        ),
        (
            "#[cfg(test)]\nmod tests {\n    pub fn f() -> openssl::x509::X509 {}\n}\n",
            &[],
        ),
        // Beyond the Python's cases, each answered as it answers them: a
        // trait's body, an unsafe and an extern function, a union's head,
        // whose fields say `pub` of their own, a module, a type alias, a
        // glob and a `self` import, which bind nothing that can be
        // followed.
        (
            "pub trait T {\n    fn f() -> openssl::X;\n}\npub unsafe extern \"C\" fn g(x: openssl::Y) {}\n\
             pub union U { x: openssl::Z }\npub mod m;\npub type A = openssl::W;\n",
            &[1, 4, 7],
        ),
        ("use ::openssl::x509::X509;\npub fn f() -> X509 {}\n", &[2]),
        (
            "use openssl::*;\nuse openssl::{self, ssl::{self}};\npub fn f() -> Ssl {}\n",
            &[],
        ),
        (
            "use openssl::{x509::X509 as Certificate, ssl::SslRef};\npub fn f() -> Certificate {}\n\
             pub static S: SslRef = x;\npub fn g(x: [u8; 2]) -> u8 {}\n",
            &[2, 3],
        ),
    ];

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// A public declaration exposes a crate's type where what a dependent
    /// sees of it names one, by a path or a name imported from the crate;
    /// a restricted one, a private one, a tuple field's private type and a
    /// test's are no exposure.
    #[test]
    fn a_public_declaration_exposes_what_its_dependents_see() {
        for (text, wanted) in EXPOSED {
            let read = words(text);
            let scoped = scopes(&read.words);
            let got: Vec<usize> = exposures(&read.words, &scoped.test, &named(&["openssl"]))
                .into_iter()
                .map(|index| read.lines[index])
                .collect();
            assert_eq!(got, *wanted, "{text}");
        }
    }

    /// Verifies: REQ-CI-39. Technique: boundary. Oracle: specification.
    /// The words end without a `;` or a closing: an item, an attribute and
    /// a `use` running to the end of the words are read to it.
    #[test]
    fn words_that_end_early_are_read_to_their_end() {
        let unclosed = |text: &[&str]| {
            text.iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        // `#[cfg(test)] fn f() {` cut after its brace, and an attribute cut
        // inside its brackets.
        let cut = unclosed(&[
            "#", "[", "test", "]", "fn", "f", "(", ")", "{", "openssl", "::",
        ]);
        let scoped = scopes(&cut);
        assert!(scoped.test.iter().all(|flag| *flag));
        let bare = unclosed(&["#", "[", "test"]);
        assert_eq!(scopes(&bare).test, [false, false, false]);
        let unended = unclosed(&["#", "[", "test", "]", "fn", "f"]);
        assert!(scopes(&unended).test.iter().all(|flag| *flag));
        assert_eq!(scopes(&unclosed(&["#", "x"])).test, [false, false]);
        assert_eq!(scopes(&unclosed(&["#", "["])).test, [false, false]);
        // A `use` with no `;`, and a `pub` declaration with no end.
        let words = unclosed(&["use", "openssl", "::", "X", "pub", "fn", "f", "(", "X"]);
        let found = exposures(&words, &[false; 9], &named(&["openssl"]));
        assert_eq!(found, [4]);
        let words = unclosed(&["pub", "struct", "S", ")", "openssl", "::", "X"]);
        assert_eq!(
            exposures(&words, &[false; 7], &named(&["openssl"])),
            Vec::<usize>::new()
        );
        // A crate's name as the very first word, and `::` at the very
        // start: no word before either.
        assert_eq!(
            namings(&unclosed(&["openssl", "::", "x"]), &named(&["openssl"])),
            [0]
        );
        assert_eq!(
            namings(
                &unclosed(&["::", "openssl", "::", "x"]),
                &named(&["openssl"])
            ),
            [1]
        );
        // A `use` at the end and a `pub` alone.
        assert_eq!(
            exposures(
                &unclosed(&["use", "pub"]),
                &[false; 2],
                &named(&["openssl"])
            ),
            Vec::<usize>::new()
        );
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// An identifier is a letter or `_` and then letters, digits and `_`.
    #[test]
    fn an_identifier_begins_with_a_letter_or_an_underscore() {
        for (word, wanted) in [
            ("_", true),
            ("a1_b", true),
            ("1a", false),
            ("", false),
            ("a-b", false),
            ("::", false),
        ] {
            assert_eq!(is_identifier(word), wanted, "{word}");
        }
    }

    /// Verifies: REQ-CI-39. Technique: partition. Oracle: specification.
    /// The words are the lexer's: no literal, comment or lifetime's quote,
    /// `::` one word, and a raw identifier its name, each on its line.
    #[test]
    fn the_words_are_the_lexer_s_without_literals_or_comments() {
        let read = words("// a\nlet r#type = a::b('c', 1.5, \"d\");\n/// doc\nfn f<'a>() {}\n");
        assert_eq!(
            read.words,
            [
                "let", "type", "=", "a", "::", "b", "(", ",", ",", ")", ";", "#", "[", "doc", "=",
                "]", "fn", "f", "<", "a", ">", "(", ")", "{", "}"
            ]
        );
        assert_eq!(read.lines[0], 2);
        assert_eq!(read.lines[read.words.len() - 1], 4);
        // A colon apart from the next, and a group of no delimiter, which
        // a macro's expansion makes and a parse of text does not.
        let colon = words("a: :b");
        assert_eq!(colon.words, ["a", ":", ":", "b"]);
        let mut stream = proc_macro2::TokenStream::new();
        stream.extend([proc_macro2::TokenTree::Group(proc_macro2::Group::new(
            proc_macro2::Delimiter::None,
            "x".parse().expect("lexes"),
        ))]);
        let read = crate::flat::Tokens::of("x", stream).expect("counted");
        assert_eq!(Words::of(read.stream()).words, ["x"]);
    }
}
