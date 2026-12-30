// SPDX-License-Identifier: Apache-2.0

//! Any text as the user interface's text reads it (decision 0426): where
//! its lines may end, its graphemes, its words and its sentences, and its
//! paragraphs' levels and each paragraph's runs as one line -- never a
//! panic, and every answer within the text: boundaries that begin and end
//! it, ascend and lie on characters' starts, the last line ending at the
//! text's end, the words covering it without a gap, the paragraphs too,
//! and the runs of a line covering it, each character once. The input's
//! bytes are read as UTF-8, a malformed byte U+FFFD.
//!
//! Checksums: none.

use atomos_text::bidirectional::Paragraphs;
use atomos_text::segmentation::{Break, graphemes, line_breaks, sentences, words};

/// Whether `offsets` begin at 0, end at `text`'s end, ascend strictly and
/// lie on characters' starts.
fn bound(text: &str, offsets: &[usize]) -> bool {
    offsets.first() == Some(&0)
        && offsets.last() == Some(&text.len())
        && offsets.windows(2).all(|pair| pair[0] < pair[1])
        && offsets.iter().all(|&offset| text.is_char_boundary(offset))
}

/// One run: the input segmented every way, and laid out a paragraph a line.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let units = graphemes(&text);
    assert!(bound(&text, units.offsets()));
    assert!(bound(&text, sentences(&text).offsets()));
    let breaks = line_breaks(&text);
    let mut at = vec![0];
    at.extend(breaks.iter().map(|opportunity| opportunity.offset));
    if text.is_empty() {
        assert!(breaks.is_empty());
    } else {
        assert!(bound(&text, &at));
        assert_eq!(breaks.last().map(|last| last.kind), Some(Break::Mandatory));
    }
    let mut end = 0;
    for word in words(&text) {
        assert_eq!(word.range.start, end);
        assert!(word.range.end > end && text.is_char_boundary(word.range.end));
        end = word.range.end;
    }
    assert_eq!(end, text.len());
    let paragraphs = Paragraphs::new(&text, None);
    let mut end = 0;
    for paragraph in paragraphs.paragraphs() {
        assert_eq!(paragraph.range.start, end);
        end = paragraph.range.end;
        let mut covered: Vec<_> = paragraphs
            .line(paragraph.range.clone())
            .into_iter()
            .map(|run| {
                assert!(run.level >= paragraph.level);
                run.range
            })
            .collect();
        covered.sort_by_key(|range| range.start);
        let mut at = paragraph.range.start;
        for range in covered {
            assert_eq!(range.start, at);
            at = range.end;
        }
        assert_eq!(at, paragraph.range.end);
    }
    assert_eq!(end, text.len());
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
