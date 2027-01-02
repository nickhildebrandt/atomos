// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/re.rs`; its items documented and its tests named
//! by what they show.
//!
//! Helpers for the regular expressions of PCRE2 the Shell builds: a
//! pattern anchored at both ends, and a text as the code units PCRE2's
//! 32-bit interface reads.

use crate::prelude::*;

/// `pattern` anchored at its beginning and its end, as `^(?:pattern)$`:
/// the group does not capture, so the pattern's own groups keep their
/// numbers.
#[must_use]
pub fn regex_make_anchored(pattern: &wstr) -> WString {
    let prefix = L!("^(?:");
    let suffix = L!(")$");
    let mut anchored = WString::with_capacity(prefix.len() + pattern.len() + suffix.len());
    anchored.push_utfstr(prefix);
    anchored.push_utfstr(pattern);
    anchored.push_utfstr(suffix);
    anchored
}

/// `s` as the characters PCRE2's 32-bit interface reads, one code unit a
/// character.
#[must_use]
pub fn to_boxed_chars(s: &wstr) -> Box<[char]> {
    s.as_char_slice().into()
}

#[cfg(test)]
mod tests {
    use atomos_aosh_pcre2::utf32::{Regex, RegexBuilder};

    use super::{regex_make_anchored, to_boxed_chars};
    use crate::prelude::*;

    /// Whether `re` matches `subject`.
    fn matches(re: &Regex, subject: &wstr) -> bool {
        re.is_match(&to_boxed_chars(subject)).unwrap()
    }

    /// The anchored form of `pattern`, built.
    fn anchored(pattern: &wstr) -> Regex {
        RegexBuilder::new()
            .build(to_boxed_chars(&regex_make_anchored(pattern)))
            .unwrap()
    }

    /// Verifies: REQ-SHELL-61. Technique: partition. Oracle: specification.
    #[test]
    fn an_anchored_pattern_matches_only_the_whole_text() {
        let re = anchored(L!("ab(.+?)"));
        assert!(!matches(&re, L!("")));
        assert!(!matches(&re, L!("ab")));
        assert!(matches(&re, L!("abcd")));
        assert!(!matches(&re, L!("xabcd")));
        assert!(matches(&re, L!("abcdefghij")));

        // An alternative is anchored as a whole, not its first and last
        // branch alone.
        let re = anchored(L!("(a+)|(b+)"));
        assert!(!matches(&re, L!("")));
        assert!(!matches(&re, L!("aabb")));
        assert!(matches(&re, L!("aaaa")));
        assert!(matches(&re, L!("bbbb")));
        assert!(!matches(&re, L!("aaaax")));
    }

    /// Verifies: REQ-SHELL-61. Technique: partition. Oracle: specification.
    #[test]
    fn anchoring_keeps_the_pattern_s_own_group_numbers() {
        let re = anchored(L!("(x)(y)?"));
        let subject = to_boxed_chars(L!("x"));
        let captures = re.captures(&subject).unwrap().unwrap();
        assert_eq!(captures.len(), 3, "the anchoring group captures nothing");
        assert_eq!(captures.get(1).map(|group| group.as_bytes().len()), Some(1));
        assert!(captures.get(2).is_none());
        assert_eq!(&*to_boxed_chars(L!("a\u{e9}")), &['a', '\u{e9}']);
    }
}
