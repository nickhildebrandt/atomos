// SPDX-License-Identifier: Apache-2.0

//! The items a source file declares, by name: what a line of an adopted
//! crate's `## Names` and `## Upstream tests` is resolved against (CONTRIBUTING
//! §5d rule 47) -- the crate's side by C-ORIGIN-1, an upstream's side by
//! whoever holds the upstream's file at the version followed (the upstream
//! watch, `atomos-ci`'s `watch`).
//!
//! A Rust file is read as the compiler reads it ([`rust`]): each item by its
//! name, and each member of a type -- a method, an associated constant or
//! type, an enum's variant, a named field -- and of a trait as
//! `<type>::<member>`. A C file is read by its declarations ([`c`]): a
//! small lexer, since a C file is no Rust and no parser of C is among
//! atomos's crates, that names each function declared or defined, each
//! tag of a `struct`, `union` or `enum`, each `typedef`'s name, each enum
//! constant, each variable of the file's scope and each `#define`.

use std::collections::BTreeSet;

/// The items the Rust file `file` declares, as [`self`] names them.
#[must_use]
pub fn rust(file: &syn::File) -> BTreeSet<String> {
    let mut declared = BTreeSet::new();
    items(&file.items, &mut declared);
    declared
}

/// The name of the type `ty` names by a path: its last segment.
fn type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) => path
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

/// The named fields of `fields`, as members of `owner`, into `declared`.
fn fields<'a>(
    owner: &str,
    fields: impl IntoIterator<Item = &'a syn::Field>,
    declared: &mut BTreeSet<String>,
) {
    for field in fields {
        if let Some(name) = &field.ident {
            declared.insert(format!("{owner}::{}", crate::syntax::unraw(name)));
        }
    }
}

/// The items `list` declares, into `declared`.
fn items(list: &[syn::Item], declared: &mut BTreeSet<String>) {
    use crate::syntax::unraw;
    for item in list {
        match item {
            syn::Item::Fn(item) => {
                declared.insert(unraw(&item.sig.ident));
            }
            syn::Item::Struct(item) => {
                let name = unraw(&item.ident);
                fields(&name, &item.fields, declared);
                declared.insert(name);
            }
            syn::Item::Union(item) => {
                let name = unraw(&item.ident);
                fields(&name, &item.fields.named, declared);
                declared.insert(name);
            }
            syn::Item::Enum(item) => {
                let name = unraw(&item.ident);
                for variant in &item.variants {
                    declared.insert(format!("{name}::{}", unraw(&variant.ident)));
                    fields(
                        &format!("{name}::{}", unraw(&variant.ident)),
                        &variant.fields,
                        declared,
                    );
                }
                declared.insert(name);
            }
            syn::Item::Trait(item) => {
                let name = unraw(&item.ident);
                for member in &item.items {
                    let member = match member {
                        syn::TraitItem::Fn(member) => Some(&member.sig.ident),
                        syn::TraitItem::Const(member) => Some(&member.ident),
                        syn::TraitItem::Type(member) => Some(&member.ident),
                        _ => None,
                    };
                    if let Some(member) = member {
                        declared.insert(format!("{name}::{}", unraw(member)));
                    }
                }
                declared.insert(name);
            }
            syn::Item::Impl(item) => {
                let Some(name) = type_name(&item.self_ty) else {
                    continue;
                };
                for member in &item.items {
                    let member = match member {
                        syn::ImplItem::Fn(member) => Some(&member.sig.ident),
                        syn::ImplItem::Const(member) => Some(&member.ident),
                        syn::ImplItem::Type(member) => Some(&member.ident),
                        _ => None,
                    };
                    if let Some(member) = member {
                        declared.insert(format!("{name}::{}", unraw(member)));
                    }
                }
            }
            syn::Item::Type(item) => {
                declared.insert(unraw(&item.ident));
            }
            syn::Item::Const(item) => {
                declared.insert(unraw(&item.ident));
            }
            syn::Item::Static(item) => {
                declared.insert(unraw(&item.ident));
            }
            syn::Item::Mod(item) => {
                declared.insert(unraw(&item.ident));
                if let Some((_, inner)) = &item.content {
                    items(inner, declared);
                }
            }
            syn::Item::Macro(item) => match &item.ident {
                // `macro_rules! name`.
                Some(name) => {
                    declared.insert(unraw(name));
                }
                // A macro's invocation among the items -- `proptest!` --
                // declares each `fn` its tokens write.
                None => functions(item.mac.tokens.clone(), declared),
            },
            syn::Item::ForeignMod(item) => {
                for foreign in &item.items {
                    let name = match foreign {
                        syn::ForeignItem::Fn(foreign) => Some(&foreign.sig.ident),
                        syn::ForeignItem::Static(foreign) => Some(&foreign.ident),
                        syn::ForeignItem::Type(foreign) => Some(&foreign.ident),
                        _ => None,
                    };
                    if let Some(name) = name {
                        declared.insert(unraw(name));
                    }
                }
            }
            _ => {}
        }
    }
}

/// The items the upstream file at `path`, of the text `text`, declares:
/// a Rust file's (`.rs`) as [`rust`] reads them, a C file's (`.c`, `.h`)
/// as [`c`] does; `None` for a file of another language, or Rust that
/// does not parse.
#[must_use]
pub fn declared(path: &str, text: &str) -> Option<BTreeSet<String>> {
    let extension = path.rsplit_once('.').map(|(_, extension)| extension);
    match extension {
        Some("rs") => syn::parse_file(text).ok().map(|file| rust(&file)),
        Some("c" | "h") => Some(c(text)),
        _ => None,
    }
}

/// Each function `tokens`, a macro's, write -- `fn` and the name after it,
/// at any depth -- into `declared`.
fn functions(tokens: proc_macro2::TokenStream, declared: &mut BTreeSet<String>) {
    let mut before_fn = false;
    for token in tokens {
        match token {
            proc_macro2::TokenTree::Ident(word) if before_fn => {
                declared.insert(crate::syntax::unraw(&word));
                before_fn = false;
            }
            proc_macro2::TokenTree::Ident(word) => before_fn = word == "fn",
            proc_macro2::TokenTree::Group(group) => {
                functions(group.stream(), declared);
                before_fn = false;
            }
            proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {
                before_fn = false;
            }
        }
    }
}

/// A token of C, as far as [`c`] reads one.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    /// An identifier or a keyword.
    Word(&'a str),
    /// Any other character that is no white space: punctuation, a digit.
    Mark(char),
}

/// C's keywords and the words of its types that a declaration's name is
/// never.
const KEYWORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
    "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
    "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
    "union", "unsigned", "void", "volatile", "while", "_Bool", "bool",
];

/// The tokens of the C text `text` -- its comments, string and character
/// literals and preprocessor lines gone -- and the name of each `#define`.
fn lexed(text: &str) -> (Vec<Token<'_>>, Vec<&str>) {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut defined = Vec::new();
    let mut at = 0;
    let mut line_start = true;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'\n' {
            line_start = true;
            at += 1;
        } else if byte.is_ascii_whitespace() {
            at += 1;
        } else if text[at..].starts_with("//") {
            at = text[at..].find('\n').map_or(bytes.len(), |end| at + end);
        } else if text[at..].starts_with("/*") {
            at = text[at + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| at + 2 + end + 2);
        } else if byte == b'#' && line_start {
            let mut end = at;
            loop {
                let line_end = text[end..]
                    .find('\n')
                    .map_or(bytes.len(), |found| end + found);
                if text[end..line_end].trim_end().ends_with('\\') && line_end < bytes.len() {
                    end = line_end + 1;
                } else {
                    end = line_end;
                    break;
                }
            }
            let directive = text[at + 1..end].trim_start();
            if let Some(rest) = directive
                .strip_prefix("define")
                .filter(|rest| rest.starts_with([' ', '\t']))
            {
                let rest = rest.trim_start();
                let name_end = rest
                    .find(|character: char| {
                        !(character.is_ascii_alphanumeric() || character == '_')
                    })
                    .unwrap_or(rest.len());
                if name_end > 0 {
                    defined.push(&rest[..name_end]);
                }
            }
            at = end;
        } else if byte == b'"' || byte == b'\'' {
            let mut end = at + 1;
            while end < bytes.len() && bytes[end] != byte {
                end += if bytes[end] == b'\\' { 2 } else { 1 };
            }
            at = end + 1;
            line_start = false;
        } else if byte.is_ascii_alphabetic() || byte == b'_' {
            let end = text[at..]
                .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
                .map_or(bytes.len(), |found| at + found);
            tokens.push(Token::Word(&text[at..end]));
            at = end;
            line_start = false;
        } else {
            let character = text[at..].chars().next().unwrap_or(' ');
            tokens.push(Token::Mark(character));
            at += character.len_utf8();
            line_start = false;
        }
    }
    (tokens, defined)
}

/// Whether `word` can name a declaration: no keyword.
fn naming(word: &str) -> bool {
    !KEYWORDS.contains(&word)
}

/// The names the C file `text` declares, as [`self`] names them.
#[must_use]
pub fn c(text: &str) -> BTreeSet<String> {
    let (tokens, defined) = lexed(text);
    let mut declared: BTreeSet<String> = defined.into_iter().map(str::to_owned).collect();
    let mut braces = 0_usize;
    let mut parentheses = 0_usize;
    // The braces' depth an enum's body opened at, while in one.
    let mut enumerating: Option<usize> = None;
    let mut statement_typedef = false;
    let mut last_typedef_word: Option<&str> = None;
    for (index, token) in tokens.iter().enumerate() {
        let next = tokens.get(index + 1);
        match token {
            Token::Mark('{') => {
                if index > 0
                    && enumerating.is_none()
                    && tokens[..index]
                        .iter()
                        .rev()
                        .take(3)
                        .any(|before| *before == Token::Word("enum"))
                {
                    enumerating = Some(braces);
                }
                braces += 1;
            }
            Token::Mark('}') => {
                braces = braces.saturating_sub(1);
                if enumerating == Some(braces) {
                    enumerating = None;
                }
            }
            Token::Mark('(') => parentheses += 1,
            Token::Mark(')') => parentheses = parentheses.saturating_sub(1),
            Token::Mark(';') if braces == 0 && parentheses == 0 => {
                if statement_typedef && let Some(name) = last_typedef_word.take() {
                    declared.insert(name.to_owned());
                }
                statement_typedef = false;
            }
            Token::Word("typedef") if braces == 0 => statement_typedef = true,
            Token::Word("struct" | "union" | "enum") => {
                if let Some(Token::Word(name)) = next
                    && naming(name)
                {
                    declared.insert((*name).to_owned());
                }
            }
            Token::Word(word) if naming(word) => {
                let before = index.checked_sub(1).and_then(|before| tokens.get(before));
                if let Some(depth) = enumerating
                    && braces == depth + 1
                    && matches!(before, Some(Token::Mark('{' | ',')))
                {
                    declared.insert((*word).to_owned());
                }
                if statement_typedef && braces == 0 {
                    // A typedef's name is its last word at the outermost
                    // parentheses, or the word after `(*` of a pointer to a
                    // function.
                    if parentheses == 0
                        || (matches!(before, Some(Token::Mark('*'))) && last_typedef_word.is_none())
                    {
                        last_typedef_word = Some(word);
                    }
                } else if braces == 0
                    && parentheses == 0
                    && (matches!(next, Some(Token::Mark('(' | '[' | '=')))
                        || (matches!(next, Some(Token::Mark(';' | ',')))
                            && matches!(before, Some(Token::Word(_) | Token::Mark('*')))))
                {
                    // A function or a variable at file scope: the word
                    // before its parameters, its bounds or its value, or
                    // after its type at its end.
                    declared.insert((*word).to_owned());
                }
            }
            _ => {}
        }
    }
    declared
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{c, rust};

    /// The names `text`, read as Rust, declares.
    fn rust_of(text: &str) -> Vec<String> {
        rust(&syn::parse_file(text).expect("Rust"))
            .into_iter()
            .collect()
    }

    /// Verifies: REQ-CI-635 (the names of `## Names`, CONTRIBUTING §5d rule
    /// 47). Technique: partition, each kind of item and member. Oracle:
    /// specification (the items the compiler reads).
    #[test]
    fn a_rust_file_declares_its_items_and_their_members() {
        assert_eq!(
            rust_of(
                "pub fn f() {}\nstruct S { a: u8, b: u8 }\nstruct T(u8);\nunion U { c: u8 }\nenum E { V, W { d: u8 } }\ntrait R { fn m(); const K: u8; type Y; }\nimpl S { fn n() {} const L: u8 = 0; }\nimpl R for T { fn m() {} const K: u8 = 0; type Y = u8; }\ntype A = u8;\nconst C: u8 = 0;\nstatic G: u8 = 0;\nmod inner { fn deep() {} }\nmod outer;\nmacro_rules! said { () => {} }\nproptest! { #[test] fn given_in_a_macro(x in 0..1) { let f = |y: u8| y; } }\nextern \"C\" { fn mpfr_add(); static mpfr_flags: u8; }\nuse std::fmt;\nimpl<'a> From<&'a [u8]> for &'a S { fn from(_: &[u8]) -> Self { todo!() } }\n"
            ),
            [
                "A",
                "C",
                "E",
                "E::V",
                "E::W",
                "E::W::d",
                "G",
                "R",
                "R::K",
                "R::Y",
                "R::m",
                "S",
                "S::L",
                "S::a",
                "S::b",
                "S::n",
                "T",
                "T::K",
                "T::Y",
                "T::m",
                "U",
                "U::c",
                "deep",
                "f",
                "given_in_a_macro",
                "inner",
                "mpfr_add",
                "mpfr_flags",
                "outer",
                "said"
            ]
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, a macro's invocation
    /// among the members of a trait, of an impl and of a foreign block, and
    /// a foreign type. Oracle: specification (an invocation among members
    /// declares nothing the compiler reads by a name; a foreign type is an
    /// item).
    #[test]
    fn a_macro_among_members_declares_nothing() {
        assert_eq!(
            rust_of(
                "trait R { members!(); fn f(); }\nimpl S { members!(); fn g() {} }\nextern \"C\" { type Opaque; members!(); fn h(); }\n"
            ),
            ["Opaque", "R", "R::f", "S::g", "h"]
        );
    }

    /// Verifies: REQ-CI-635. Technique: partition, a file of each
    /// language read and of none. Oracle: specification (the reader of its
    /// extension).
    #[test]
    fn an_upstream_file_is_read_by_its_language() {
        assert_eq!(
            super::declared("src/a.rs", "fn a() {}\n"),
            Some(["a".to_owned()].into())
        );
        assert_eq!(
            super::declared("lib/quirc.h", "int quirc_count(void);\n"),
            Some(["quirc_count".to_owned()].into())
        );
        assert_eq!(
            super::declared("lib/decode.c", "static int f(void) { return 0; }\n"),
            Some(["f".to_owned()].into())
        );
        assert_eq!(super::declared("src/a.rs", "fn (\n"), None);
        assert_eq!(
            super::declared("protocol/wayland.dtd", "<!ELEMENT a>"),
            None
        );
        assert_eq!(super::declared("Makefile", "all:"), None);
    }

    /// The names `text`, read as C, declares.
    fn c_of(text: &str) -> Vec<String> {
        c(text).into_iter().collect()
    }

    /// Verifies: REQ-CI-635. Technique: a table of cases, one a kind of C
    /// declaration and one each of what is no declaration. Oracle:
    /// specification (C11's declarations, as quirc and libwayland write
    /// them).
    #[test]
    fn a_c_file_declares_its_functions_tags_typedefs_constants_and_macros() {
        let cases: &[(&str, &[&str])] = &[
            (
                "int quirc_decode(struct quirc_code *c);",
                &["quirc_code", "quirc_decode"],
            ),
            (
                "static void flood(int x)\n{\n\tif (x) flood(x - 1);\n\treturn;\n}\n",
                &["flood"],
            ),
            ("struct quirc { int w; };", &["quirc"]),
            ("union value { int i; };", &["value"]),
            (
                "enum quirc_decode_error_t {\n\tQUIRC_SUCCESS = 0,\n\tQUIRC_ERROR_INVALID_GRID_SIZE,\n};",
                &[
                    "QUIRC_ERROR_INVALID_GRID_SIZE",
                    "QUIRC_SUCCESS",
                    "quirc_decode_error_t",
                ],
            ),
            ("typedef struct { int x; } quirc_point;", &["quirc_point"]),
            ("typedef unsigned char quirc_pixel_t;", &["quirc_pixel_t"]),
            (
                "typedef int (*span_func_t)(void *user, int y);",
                &["span_func_t"],
            ),
            (
                "#define QUIRC_MAX_REGIONS 254\n#define QUIRC_ASSERT(x) \\\n\tdo { } while (0)\n# define  SPACED 1\n#include <stdint.h>\n",
                &["QUIRC_ASSERT", "QUIRC_MAX_REGIONS", "SPACED"],
            ),
            (
                "static const char *const names[] = { \"a(b\", 'c' };\nint counter = 0;\nint plain;\n",
                &["counter", "names", "plain"],
            ),
            ("/* int hidden(void); */ // int also(void);\n", &[]),
            ("#define \n#define (x) 1\n", &[]),
            ("void f(void) { int local = 0; g(local); }", &["f"]),
        ];
        for (text, wanted) in cases {
            assert_eq!(c_of(text), *wanted, "{text}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-635. Technique: property, any text. Oracle:
        /// invariant (the lexer reads any text to its end, and every name it
        /// gives is a word of C).
        #[test]
        fn any_text_read_as_c_gives_words(text in "\\PC{0,300}") {
            for name in c(&text) {
                prop_assert!(!name.is_empty());
                prop_assert!(name.chars().all(|character| character.is_ascii_alphanumeric() || character == '_'));
            }
        }
    }
}
