// SPDX-License-Identifier: Apache-2.0

//! A machine's serial console made into words as the acceptance tests'
//! harness reads what a guest writes there (`atomos_testkit::qemu::plain`,
//! over atomos-test-world's one reader of a console's sequences; §7: every
//! parser boundary) -- a hostile image writes what it likes. Whatever the
//! bytes, the words come back, never a panic; they hold no escape and no
//! carriage return; the words of words are themselves; and the words of a
//! log read up to a line's end, or up to any character, begin the words of
//! the whole, so that a word a wait found in what was read so far stays
//! found as the log grows. The input's first byte picks where it is cut;
//! the rest is the console's bytes, read lossy as a log reads them. Seeds:
//! a kernel's line, systemd's welcome, a halt, the harness's context
//! markers, a command ended by an escape, a sequence left open at a line's
//! end, and a cut at the very end.
//!
//! Checksums: none.

use atomos_testkit::qemu::plain;

/// The escape that begins every sequence a console writes.
const ESCAPE: char = '\u{1b}';

/// One run: the console's bytes made into words whole, and the words of
/// what was read up to the cut the first byte picks held to them.
fn exercise(data: &[u8]) {
    let Some((&at, said)) = data.split_first() else {
        return;
    };
    let said = String::from_utf8_lossy(said);
    let whole = plain(&said);
    assert!(
        !whole.contains(ESCAPE) && !whole.contains('\r'),
        "an escape or a carriage return is left in {whole:?}"
    );
    assert_eq!(plain(&whole), whole, "the words are not their own words");
    let ends: Vec<usize> = said.match_indices('\n').map(|(end, _)| end + 1).collect();
    let at_a_line = ends.get(usize::from(at) % ends.len().max(1)).copied();
    let at_a_character = said.char_indices().nth(usize::from(at)).map(|(cut, _)| cut);
    for cut in [at_a_line, at_a_character].into_iter().flatten() {
        let so_far = plain(&said[..cut]);
        assert!(
            whole.starts_with(&so_far),
            "the words read up to {cut}, {so_far:?}, do not begin the words of the whole, {whole:?}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
