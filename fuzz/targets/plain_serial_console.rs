// SPDX-License-Identifier: Apache-2.0

//! A machine's serial console, made into words as `atomos test` and the
//! acceptance tests' harness read every line a guest writes there
//! (`atomos_qemu::serial::plain`, which `atomos_qemu::serial::Log` applies
//! to its whole lines as each ends; §7: every parser boundary). Whatever
//! the bytes -- a hostile image writes what it likes -- the words come
//! back, never a panic or a loop without end; they hold no escape and no
//! carriage return; and they are the words of each line one after the
//! other, so that a log read in whatever parts gives the same words as
//! one read whole.

/// The escape that begins every sequence a console writes.
const ESCAPE: char = '\u{1b}';

/// One run: the console's bytes, read as a log reads them (lossy), made
/// into words whole, line by line, and cut after one line of them.
fn exercise(data: &[u8]) {
    let Some((&at, said)) = data.split_first() else {
        return;
    };
    let said = String::from_utf8_lossy(said);
    let whole = atomos_qemu::serial::plain(&said);
    assert!(
        !whole.contains(ESCAPE) && !whole.contains('\r'),
        "an escape or a carriage return is left in the words"
    );
    let by_lines: String = said
        .split_inclusive('\n')
        .map(atomos_qemu::serial::plain)
        .collect();
    assert!(
        by_lines == whole,
        "the words of the lines one after the other are not the words of the whole"
    );
    let ends: Vec<usize> = said.match_indices('\n').map(|(end, _)| end + 1).collect();
    if let Some(&cut) = ends.get(usize::from(at) % ends.len().max(1)) {
        let (before, after) = said.split_at(cut);
        let parts = atomos_qemu::serial::plain(before) + &atomos_qemu::serial::plain(after);
        assert!(
            parts == whole,
            "the words of a log cut after a line are not the words of it whole"
        );
    }
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("plain_serial_console: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
