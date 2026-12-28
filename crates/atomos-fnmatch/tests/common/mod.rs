// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: the cases glibc's answers
//! were written down for, which `answered.rs` holds the matcher to and the
//! oracle test `glibc.rs` asks the library again.

use atomos_fnmatch::Flags;

/// Patterns, names, flags and glibc 2.41's `fnmatch(3)` answer for each in
/// the C locale, one class of every branch of its reading: `answered.rs`
/// holds the matcher to each answer, and the oracle test `glibc.rs` asks
/// the library for each again.
pub(crate) const ANSWERED: &[(&str, &str, Flags, bool)] = &[
    // Plain characters and the end of either.
    ("", "", Flags::NONE, true),
    ("", "a", Flags::NONE, false),
    ("a", "", Flags::NONE, false),
    ("abc", "abc", Flags::NONE, true),
    ("abc", "abd", Flags::NONE, false),
    // A star: any run, none included; a star at the end; stars and their parts.
    ("*", "", Flags::NONE, true),
    ("*", "anything", Flags::NONE, true),
    ("a*", "a", Flags::NONE, true),
    ("a*b*c", "aXbYbZc", Flags::NONE, true),
    ("a*b*c", "aXbYbZ", Flags::NONE, false),
    ("**a", "ba", Flags::NONE, true),
    ("*?", "", Flags::NONE, false),
    ("*??", "ab", Flags::NONE, true),
    ("*??", "a", Flags::NONE, false),
    ("a*?", "ab", Flags::NONE, true),
    ("*[b]", "ab", Flags::NONE, true),
    ("*[b]c", "abxbc", Flags::NONE, true),
    ("*[b]", "aa", Flags::NONE, false),
    ("*\\b", "ab", Flags::NONE, true),
    ("*\\b", "a\\b", Flags::NONE, true),
    ("*\\", "a\\", Flags::NONE, false),
    ("*\\", "a\\", Flags::NOESCAPE, true),
    ("*b*", "aaa", Flags::NONE, false),
    ("*b*", "aba", Flags::NONE, true),
    ("*/b", "a/b", Flags::NONE, true),
    // A question mark: one character, and the end.
    ("?", "a", Flags::NONE, true),
    ("?", "", Flags::NONE, false),
    ("a?c", "abc", Flags::NONE, true),
    // The escape: a character as itself, a trailing one, and none under NOESCAPE.
    ("\\*", "*", Flags::NONE, true),
    ("\\*", "a", Flags::NONE, false),
    ("a\\", "a\\", Flags::NONE, false),
    ("a\\", "a\\", Flags::NOESCAPE, true),
    ("\\*", "\\*", Flags::NOESCAPE, true),
    ("\\*", "\\x", Flags::NOESCAPE, true),
    // Sets: members, complements both ways, a ] first, ranges and their ends.
    ("[abc]", "b", Flags::NONE, true),
    ("[abc]", "d", Flags::NONE, false),
    ("[!abc]", "d", Flags::NONE, true),
    ("[!abc]", "b", Flags::NONE, false),
    ("[^abc]", "d", Flags::NONE, true),
    ("[]a]", "]", Flags::NONE, true),
    ("[!]a]", "]", Flags::NONE, false),
    ("[!]a]", "b", Flags::NONE, true),
    ("[a-c]x", "bx", Flags::NONE, true),
    ("[a-c]x", "dx", Flags::NONE, false),
    ("[a-]", "-", Flags::NONE, true),
    ("[z-a]", "m", Flags::NONE, false),
    ("[a-c-e]", "d", Flags::NONE, false),
    ("[a-c-e]", "-", Flags::NONE, true),
    ("[a-\\c]", "b", Flags::NONE, true),
    ("[a-\\", "b", Flags::NONE, false),
    ("[a-", "b", Flags::NONE, false),
    ("[\\]]", "]", Flags::NONE, true),
    ("[\\", "\\", Flags::NONE, false),
    ("[\\]]", "\\]", Flags::NOESCAPE, true),
    ("[\\a]", "\\", Flags::NOESCAPE, true),
    ("[a\\]", "a", Flags::NONE, false),
    ("[a\\", "a", Flags::NONE, false),
    ("a[b]", "a", Flags::NONE, false),
    // Sets never closed: the [ itself, a member found before the end too.
    ("[ab", "[ab", Flags::NONE, true),
    ("[ab", "a", Flags::NONE, false),
    ("[[", "[[", Flags::NONE, true),
    ("[a\\", "[a\\", Flags::NONE, false),
    // Classes: known, unknown, a name that is none, a z, the rest of a set passed.
    ("[[:alpha:]]", "a", Flags::NONE, true),
    ("[[:alpha:]]", "1", Flags::NONE, false),
    ("[[:alnum:]]", "1", Flags::NONE, true),
    ("[[:blank:]]", " ", Flags::NONE, true),
    ("[[:cntrl:]]", "\u{1}", Flags::NONE, true),
    ("[[:digit:]]", "7", Flags::NONE, true),
    ("[[:graph:]]", "~", Flags::NONE, true),
    ("[[:lower:]]", "A", Flags::NONE, false),
    ("[[:print:]]", " ", Flags::NONE, true),
    ("[[:punct:]]", "!", Flags::NONE, true),
    ("[[:space:]]", "\u{b}", Flags::NONE, true),
    ("[[:upper:]]", "A", Flags::NONE, true),
    ("[[:xdigit:]]", "f", Flags::NONE, true),
    ("[[:xdigit:]]", "g", Flags::NONE, false),
    ("[[:nosuch:]]", "a", Flags::NONE, false),
    ("[[:alpha]", "a", Flags::NONE, true),
    ("[[:alpha]", ":", Flags::NONE, true),
    ("[[:Alpha:]]", "A", Flags::NONE, false),
    ("[[:zz:]]", "z", Flags::NONE, false),
    ("[[:abcdefghi:]]", "a", Flags::NONE, false),
    ("[a[:nosuch:]]", "a", Flags::NONE, true),
    ("[[:nosuch:]a]", "a", Flags::NONE, false),
    ("[a[:alpha]]", "a", Flags::NONE, false),
    ("[a[:alpha:]", "a", Flags::NONE, false),
    ("[a[:alpha:]]", "a", Flags::NONE, true),
    ("[!a[:digit:]]", "a", Flags::NONE, false),
    // Equivalence classes and collating symbols of one character.
    ("[[=a=]]", "a", Flags::NONE, true),
    ("[[=a=]]", "b", Flags::NONE, false),
    ("[[=a]", "=", Flags::NONE, true),
    ("[[=]", "[", Flags::NONE, true),
    ("[a[=b=]]", "a", Flags::NONE, true),
    ("[a[=b]]", "a", Flags::NONE, false),
    ("[a[=]", "a", Flags::NONE, false),
    ("[[.a.]]", "a", Flags::NONE, true),
    ("[[.a.]]", "b", Flags::NONE, false),
    ("[[.ab.]]", "a", Flags::NONE, false),
    ("[[.a]", "a", Flags::NONE, false),
    ("[[.a.]-c]", "b", Flags::NONE, true),
    ("[[.a.]-c]", "-", Flags::NONE, false),
    ("[a-[.c.]]", "b", Flags::NONE, true),
    ("[a-[.cd.]]", "b", Flags::NONE, false),
    ("[a-[.c]", "b", Flags::NONE, false),
    ("[a[.b.]]", "a", Flags::NONE, true),
    ("[a[.b]", "a", Flags::NONE, false),
    // PATHNAME: a wildcard takes no /, a / only by a /, a star before a / or an escaped one.
    ("a/b", "a/b", Flags::PATHNAME, true),
    ("a?b", "a/b", Flags::PATHNAME, false),
    ("a[/]b", "a/b", Flags::PATHNAME, false),
    ("a[!x]b", "a/b", Flags::PATHNAME, false),
    ("a*b", "a/b", Flags::PATHNAME, false),
    ("*", "a/b", Flags::PATHNAME, false),
    ("*/b", "a/b", Flags::PATHNAME, true),
    ("*/b", "ab", Flags::PATHNAME, false),
    ("*/*", "a/b/c", Flags::PATHNAME, false),
    ("*b", "a/b", Flags::PATHNAME, false),
    ("*\\/b", "a/b", Flags::PATHNAME, false),
    ("a\\/b", "a/b", Flags::PATHNAME, true),
    ("*?", "/", Flags::PATHNAME, false),
    ("*a", "b/a", Flags::PATHNAME, false),
    ("*[a]", "b/a", Flags::PATHNAME, false),
    // PERIOD: a leading . only by a ., wildcards after it.
    ("*", ".a", Flags::PERIOD, false),
    (".*", ".a", Flags::PERIOD, true),
    ("?a", ".a", Flags::PERIOD, false),
    ("[.]a", ".a", Flags::PERIOD, false),
    ("\\.a", ".a", Flags::PERIOD, true),
    ("a*", "a.b", Flags::PERIOD, true),
    ("*?[.]x", "a.x", Flags::PERIOD, false),
    ("*.a", ".a", Flags::PERIOD, false),
    // Both: the . after each / is leading too, but not after an escaped /.
    ("a/*", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), false),
    ("a/.*", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), true),
    ("a/?b", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), false),
    (
        "a/[.]b",
        "a/.b",
        Flags::PATHNAME.union(Flags::PERIOD),
        false,
    ),
    ("a\\/*", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), true),
    ("*/.b", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), true),
    ("*/*", "a/.b", Flags::PATHNAME.union(Flags::PERIOD), false),
];

/// Patterns with a class's name of a length about glibc's
/// `CHARCLASS_NAME_MAX`, 2048, and the library's answer for each against
/// the name `a` with no flag. Read as a set, a name that never closes is a
/// member `[` up to the limit and matches nothing at it; passed over after
/// a match, the count takes the character after the letters too.
pub(crate) fn at_the_class_limit() -> Vec<(String, bool)> {
    let letters = |count: usize| "a".repeat(count);
    vec![
        (format!("[[:{}]", letters(2047)), true),
        (format!("[[:{}]", letters(2048)), false),
        (format!("[a[:{}]", letters(2046)), true),
        (format!("[a[:{}]", letters(2047)), false),
    ]
}
