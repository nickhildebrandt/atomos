// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-BACKUP-193. Technique: syntax. Oracle: relation.
//!
//! What the backup keeps on the machine (`atomos_backup_moment::keeping`),
//! as Files reads it from the backup's own files (section 7: every parser
//! boundary): the settings' interval and a pool's list of datasets, the
//! input read as both. Read or none, never a panic; an interval read is a
//! whole number of days from one that the last `every=` line writes; a list
//! names the first word of each of its lines as the shell's `read` splits
//! it -- a line break ending the line, the blanks a space or a tab, those
//! before the word dropped -- that is no comment, never the word of a last
//! line without a line break, and no word that no line begins with. Its
//! seeds are a machine's settings, a pool's list with a comment and both
//! keys, and intervals of nought, with leading zeros and past 64 bits. The
//! files are the image's own, which a person cannot write; a fault there
//! tells a person versions are kept where they are not.
//!
//! Checksums: none.

use atomos_backup_moment::keeping::{EVERY, every, lists};

/// One run: the input read as settings and as a pool's list.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Some(days) = every(&text) {
        assert!(days >= 1, "an interval of no day: {days}");
        let last = text
            .lines()
            .filter_map(|line| line.strip_prefix(EVERY)?.strip_prefix('='))
            .next_back()
            .expect("an interval read from no line");
        assert_eq!(last.parse::<u64>().ok(), Some(days), "{last:?}");
    }
    // The shell's `read -r dataset _ _`: a line a line break ends, its
    // blanks -- a space or a tab -- before the first word dropped, the word
    // ending at the next blank; none blank or a comment.
    let firsts: Vec<&str> = text
        .split('\n')
        .rev()
        .skip(1)
        .map(|line| {
            let word = line.trim_start_matches([' ', '\t']);
            &word[..word.find([' ', '\t']).unwrap_or(word.len())]
        })
        .filter(|word| !word.is_empty() && !word.starts_with('#'))
        .collect();
    for first in &firsts {
        assert!(lists(&text, first), "{first:?} not named");
    }
    // The last line, without a line break, is never read.
    let last = text.rsplit('\n').next().unwrap_or_default();
    let unread = last.trim_start_matches([' ', '\t']);
    let unread = &unread[..unread.find([' ', '\t']).unwrap_or(unread.len())];
    assert_eq!(lists(&text, unread), firsts.contains(&unread), "{unread:?}");
    let unnamed = "\u{1}";
    assert_eq!(lists(&text, unnamed), firsts.contains(&unnamed));
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
