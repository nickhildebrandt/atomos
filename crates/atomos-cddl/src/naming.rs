// SPDX-License-Identifier: Apache-2.0

//! A schema's names said as each language's code names things: a rule's
//! `kebab-case` as a type's `UpperCamelCase`, a member's `snake_case` kept,
//! an enumeration's value as a variant (`UpperCamelCase` in Rust,
//! `kUpperCamelCase` in Chromium's C++), and a number written with the
//! separators each language reads.

/// `name`'s words -- split at `-`, `_` and `.` -- each begun with a capital.
#[must_use]
pub fn upper_camel(name: &str) -> String {
    name.split(['-', '_', '.'])
        .filter(|word| !word.is_empty())
        .map(|word| {
            let mut characters = word.chars();
            characters.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + characters.as_str()
            })
        })
        .collect()
}

/// `name`'s words joined by `_`, in lower case: a field's or a function's.
#[must_use]
pub fn snake(name: &str) -> String {
    name.replace(['-', '.'], "_").to_ascii_lowercase()
}

/// `number` in decimal, its digits grouped by threes with `separator` from
/// five digits on, as Rust's `unreadable_literal` and Chromium's style read
/// a long literal.
#[must_use]
pub fn grouped(number: i128, separator: char) -> String {
    let digits = number.unsigned_abs().to_string();
    let sign = if number < 0 { "-" } else { "" };
    if digits.len() < 5 {
        return format!("{sign}{digits}");
    }
    let mut written = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            written.push(separator);
        }
        written.push(digit);
    }
    format!("{sign}{written}")
}

/// Whether `name` is a name the generated code can carry in both
/// languages: words of lower-case ASCII letters and digits, each begun with
/// a letter, joined by single hyphens (`kebab-case`). Two such names give
/// two distinct names in each case the code writes them in, which a name
/// with `_` or `.`, a word begun with a digit or an upper-case letter would
/// not (`a-1` and `a1` are both `A1`).
#[must_use]
pub fn is_plain(name: &str) -> bool {
    name.split('-').all(|word| {
        word.starts_with(|first: char| first.is_ascii_lowercase())
            && word
                .chars()
                .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
    })
}

/// The type names the generated code defines or uses unqualified itself,
/// in either language: a record, choice or enumeration of one of these
/// names would shadow it.
pub const RESERVED_TYPES: &[&str] = &[
    "Append",
    "AppendNull",
    "Box",
    "Counted",
    "Decode",
    "Decoded",
    "DecodesAndEncodesAgain",
    "DecodingIsTotalAndEncodesTheSameBytes",
    "Descriptor",
    "Drawn",
    "Each",
    "Encode",
    "Encoded",
    "Err",
    "Item",
    "KindOf",
    "Listed",
    "Malformed",
    "None",
    "Ok",
    "Option",
    "Read",
    "ReadBool",
    "ReadBytes",
    "ReadDescriptor",
    "ReadInteger",
    "ReadText",
    "Reading",
    "Record",
    "Result",
    "Self",
    "Some",
    "Source",
    "String",
    "Unwritable",
    "Value",
    "Vec",
    "Vector",
    "Write",
    "WriteBytes",
    "WriteDescriptor",
    "WriteInteger",
    "WriteItem",
    "WriteText",
    "Writing",
];

/// The member names neither language takes as a field's: each one's
/// keywords, reserved words and the macros of C's library a field's name
/// meets in Chromium's headers; `reading`, the parameter the generated
/// Rust reads a record's members with after binding each by its name; and
/// `e`, which the repository binds nothing as (C-ERROR-2).
pub const RESERVED_MEMBERS: &[&str] = &[
    "abstract",
    "alignas",
    "alignof",
    "and",
    "and_eq",
    "as",
    "asm",
    "assert",
    "async",
    "auto",
    "await",
    "become",
    "bitand",
    "bitor",
    "bool",
    "box",
    "break",
    "case",
    "catch",
    "char",
    "char16_t",
    "char32_t",
    "char8_t",
    "class",
    "co_await",
    "co_return",
    "co_yield",
    "compl",
    "concept",
    "const",
    "const_cast",
    "consteval",
    "constexpr",
    "constinit",
    "continue",
    "crate",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dyn",
    "dynamic_cast",
    "e",
    "else",
    "enum",
    "errno",
    "explicit",
    "export",
    "extern",
    "false",
    "final",
    "float",
    "fn",
    "for",
    "friend",
    "gen",
    "goto",
    "if",
    "impl",
    "in",
    "inline",
    "int",
    "let",
    "long",
    "loop",
    "macro",
    "major",
    "match",
    "minor",
    "mod",
    "move",
    "mut",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "not",
    "not_eq",
    "nullptr",
    "operator",
    "or",
    "or_eq",
    "override",
    "priv",
    "private",
    "protected",
    "pub",
    "public",
    "reading",
    "ref",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "self",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "stderr",
    "stdin",
    "stdout",
    "struct",
    "super",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "trait",
    "true",
    "try",
    "type",
    "typedef",
    "typeid",
    "typename",
    "typeof",
    "union",
    "unsafe",
    "unsigned",
    "unsized",
    "use",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "where",
    "while",
    "xor",
    "xor_eq",
    "yield",
];
