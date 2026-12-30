// SPDX-License-Identifier: Apache-2.0

//! A literal's characters, each with the forms its case lets it take, and
//! the rarest of them: what a literal's search waits for at memchr's
//! speed, so that the lazy DFA reads only where a match can begin.
//!
//! A match of a literal holds each of its characters in one of its forms
//! -- the character itself, or, case ignored, each its simple case folding
//! gives, `k` as `k`, `K` or KELVIN SIGN -- so it holds the rarest one's at
//! a place a fixed number of bytes after its start, that number between the
//! shortest and the longest the characters before it take. The rarest is
//! the one whose forms' first bytes the text holds fewest of, counted in
//! the chunk the first search begins in.

use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};

use crate::chunks::widened;

/// The most first bytes a character waited for may have: memchr3's.
const MOST: usize = 3;

/// A literal's characters, each as its forms.
#[derive(Debug, Clone)]
pub(crate) struct Literal {
    /// The characters, in their order.
    characters: Vec<Forms>,
}

/// A character's forms.
#[derive(Debug, Clone)]
struct Forms {
    /// Their first bytes, each once.
    firsts: Vec<u8>,
    /// The fewest bytes one takes.
    shortest: u64,
    /// The most.
    longest: u64,
}

/// The character a search waits for: its forms' first bytes, and how many
/// bytes after a match's start it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rare {
    /// The first bytes, `count` of them.
    bytes: [u8; MOST],
    /// How many.
    count: usize,
    /// The fewest bytes the characters before it take.
    pub(crate) shortest: u64,
    /// The most.
    pub(crate) longest: u64,
    /// The literal's first character's first bytes, `opening` of them:
    /// a match begins with one.
    openers: [u8; MOST],
    /// How many.
    opening: usize,
}

impl Literal {
    /// The characters of `text`, each in its forms of either case where
    /// `insensitive`.
    pub(crate) fn of(text: &str, insensitive: bool) -> Self {
        let characters = text
            .chars()
            .map(|character| {
                let mut class = ClassUnicode::new([ClassUnicodeRange::new(character, character)]);
                if insensitive {
                    class.case_fold_simple();
                }
                let forms: Vec<char> = class
                    .iter()
                    .flat_map(|range| range.start()..=range.end())
                    .collect();
                let mut firsts: Vec<u8> = forms
                    .iter()
                    .filter_map(|form| form.encode_utf8(&mut [0; 4]).bytes().next())
                    .collect();
                firsts.sort_unstable();
                firsts.dedup();
                let lengths = forms.iter().map(|form| widened(form.len_utf8()));
                Forms {
                    firsts,
                    shortest: lengths.clone().min().unwrap_or_default(),
                    longest: lengths.max().unwrap_or_default(),
                }
            })
            .collect();
        Self { characters }
    }

    /// The character to wait for: of those whose forms begin with at most
    /// three bytes, the one whose first bytes `sample` holds fewest of, the
    /// earliest of equals; none where no character's forms begin so.
    pub(crate) fn rarest(&self, sample: &[u8]) -> Option<Rare> {
        let mut counts = [0_usize; 256];
        for &byte in sample {
            counts[usize::from(byte)] += 1;
        }
        let (mut shortest, mut longest) = (0, 0);
        let mut rarest: Option<(usize, Rare)> = None;
        for forms in &self.characters {
            let mut bytes = [0; MOST];
            if let Some(slots) = bytes.get_mut(..forms.firsts.len()) {
                slots.copy_from_slice(&forms.firsts);
                let count = forms
                    .firsts
                    .iter()
                    .map(|&byte| counts[usize::from(byte)])
                    .sum();
                if rarest.is_none_or(|(least, _)| count < least) {
                    let chosen = Rare {
                        bytes,
                        count: forms.firsts.len(),
                        shortest,
                        longest,
                        openers: [0; MOST],
                        opening: 0,
                    };
                    rarest = Some((count, chosen));
                }
            }
            shortest += forms.shortest;
            longest += forms.longest;
        }
        let opening = self.characters.first().map(|forms| forms.firsts.as_slice());
        rarest.map(|(_, mut rare)| {
            if let Some(firsts) = opening
                && let Some(slots) = rare.openers.get_mut(..firsts.len())
            {
                slots.copy_from_slice(firsts);
                rare.opening = firsts.len();
            }
            rare
        })
    }
}

impl Rare {
    /// Whether a match may begin with `byte`: one of the first character's
    /// first bytes, any byte where it has more than three.
    pub(crate) fn opens(&self, byte: Option<u8>) -> bool {
        let openers = self.openers.get(..self.opening).unwrap_or_default();
        openers.is_empty() || byte.is_some_and(|byte| openers.contains(&byte))
    }

    /// The first of its bytes in `bytes`.
    pub(crate) fn find(&self, bytes: &[u8]) -> Option<usize> {
        match self.bytes.get(..self.count).unwrap_or_default() {
            [one] => memchr::memchr(*one, bytes),
            [one, two] => memchr::memchr2(*one, *two, bytes),
            [one, two, three] => memchr::memchr3(*one, *two, *three, bytes),
            _ => None,
        }
    }

    /// The last of its bytes in `bytes`.
    pub(crate) fn find_last(&self, bytes: &[u8]) -> Option<usize> {
        match self.bytes.get(..self.count).unwrap_or_default() {
            [one] => memchr::memrchr(*one, bytes),
            [one, two] => memchr::memrchr2(*one, *two, bytes),
            [one, two, three] => memchr::memrchr3(*one, *two, *three, bytes),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Forms, Literal, Rare};

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_character_s_forms_are_those_its_case_folding_gives() {
        // `k` as `k`, `K` and KELVIN SIGN, of one byte and three.
        let k = Literal::of("k", true);
        assert_eq!(k.characters[0].firsts, [b'K', b'k', 0xE2]);
        assert_eq!((k.characters[0].shortest, k.characters[0].longest), (1, 3));
        // Sensitive, a character is its own one form.
        let sensitive = Literal::of("\u{E4}", false);
        assert_eq!(sensitive.characters[0].firsts, [0xC3]);
        assert_eq!(
            (
                sensitive.characters[0].shortest,
                sensitive.characters[0].longest
            ),
            (2, 2)
        );
        // A character without a case has one form either way.
        assert_eq!(Literal::of("7", true).characters[0].firsts, [b'7']);
    }

    /// Verifies: R23.19. Technique: boundary. Oracle: specification.
    #[test]
    fn the_rarest_character_in_the_sample_is_waited_for_after_those_before_it() {
        let literal = Literal::of("kay", true);
        // `y` is absent from the sample: it is waited for, after `k` and
        // `a`, of one to three bytes and of one.
        assert_eq!(
            literal.rarest(b"kaka ka"),
            Some(Rare {
                bytes: [b'Y', b'y', 0],
                count: 2,
                shortest: 2,
                longest: 4,
                openers: [b'K', b'k', 0xE2],
                opening: 3,
            })
        );
        // Equally rare: the earliest.
        assert_eq!(literal.rarest(b"").map(|rare| rare.shortest), Some(0));
        // A character whose forms begin with more than three bytes is never
        // waited for (no case folding makes one today; a literal of such
        // characters alone is searched by the lazy DFA).
        let four = Literal {
            characters: vec![Forms {
                firsts: vec![1, 2, 3, 4],
                shortest: 1,
                longest: 1,
            }],
        };
        assert_eq!(four.rarest(b""), None);
        // A first character of four is waited for by no byte of its own:
        // any start opens a match.
        let after = Literal {
            characters: vec![
                four.characters[0].clone(),
                Literal::of("y", false).characters[0].clone(),
            ],
        };
        assert_eq!(
            after.rarest(b""),
            Some(Rare {
                bytes: [b'y', 0, 0],
                count: 1,
                shortest: 1,
                longest: 1,
                openers: [0; 3],
                opening: 0,
            })
        );
        let found = Rare {
            bytes: *b"abc",
            count: 3,
            shortest: 0,
            longest: 0,
            openers: [b'a', 0, 0],
            opening: 1,
        };
        // A match begins with the first character's byte; with none known,
        // with any.
        assert_eq!(
            [Some(b'a'), Some(b'b'), None].map(|byte| found.opens(byte)),
            [true, false, false]
        );
        assert!(
            Rare {
                opening: 0,
                ..found
            }
            .opens(None)
        );
        assert_eq!(found.find(b"xxcxa"), Some(2));
        assert_eq!(found.find_last(b"xaxcx"), Some(3));
        let one = Rare { count: 1, ..found };
        assert_eq!(
            (one.find(b"xxa"), one.find_last(b"axa")),
            (Some(2), Some(2))
        );
        let two = Rare { count: 2, ..found };
        assert_eq!(
            (two.find(b"xxb"), two.find_last(b"bxa")),
            (Some(2), Some(2))
        );
        let none = Rare { count: 0, ..found };
        assert_eq!((none.find(b"abc"), none.find_last(b"abc")), (None, None));
    }
}
