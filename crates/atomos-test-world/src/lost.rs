// SPDX-License-Identifier: Apache-2.0

//! What of a test daemon's log is lost (docs/boot/testd.md, "Said on its
//! line"): each stretch of the octets QEMU logged of its line that is no
//! record, and -- once the machine's QEMU has ended, nothing more to come --
//! a record not whole at the end; but the one stretch each reset the test
//! declared as it caused it may leave. One reckoning for both readers of
//! the log, the test kit and `atomos test`, so that what one excuses the
//! other excuses too.
//!
//! The daemon is the line's one writer, so a stretch that is no record is a
//! defect or a reset; a line it hid -- `TESTD failed ...` among them --
//! would read as never said, and an assertion that it was not said would
//! pass on it. A reset cuts at most the record in flight as it came: a
//! declaration, the log's length as the test was about to cause it,
//! excuses exactly one stretch -- the first not excused already that begins
//! at or after the end of the last whole record within that length, as a
//! record whole by then was not cut -- and only where it ends before the
//! first line of the next boot ([`crate::answer::BOOTED`] with an ID not
//! the one the boot it was declared in said), as the daemon of the boot
//! after the reset says nothing the reset cut. A declaration made before
//! the daemon of its boot said its booted line knows no boot of its: its
//! stretch ends before the first booted line after it. A declaration that
//! cut nothing excuses nothing later.
//!
//! And only a stretch a record cut short comes to: cut short with another
//! record after it, or -- as the next boot's octets fill out the length it
//! said -- a header that ends where the next record begins, no line feed
//! where its length ends, or a payload its checksum refuses; or a record
//! not whole at the end once QEMU has ended. Octets with no separator, a
//! length longer than any record and a payload that is no UTF-8 are no
//! record cut short, and are never excused.

use crate::answer::BOOTED;
use crate::record::{Damage, Reading};

/// Why a record not whole at the end of the log is lost once the machine's
/// QEMU has ended: nothing more of it comes.
pub const UNENDED: &str = "a record not whole where the machine's QEMU has ended";

/// What a record cut short within its write comes to, read with the octets
/// that followed it (the record reader's test of a record cut at every
/// octet).
const CUT_SHORT: [Damage; 4] = [
    Damage::Cut,
    Damage::Header,
    Damage::Unended,
    Damage::Checksum,
];

/// A stretch of a daemon's log that is no line of its: where, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lost {
    /// The offset of its first octet.
    pub at: usize,
    /// The offset after its last.
    pub to: usize,
    /// Why it is no line, in words.
    pub why: &'static str,
}

impl std::fmt::Display for Lost {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "octets {} to {}: {}", self.at, self.to, self.why)
    }
}

/// The stretches of a daemon's log, `length` octets read as `reading`, that
/// are lost and no declaration excuses, in order: each stretch that is no
/// record, and -- where its QEMU has `ended` -- a record not whole at the
/// end; each declared reset, the log's length as it was declared, in the
/// order they were, excusing the one stretch it may leave (the module's
/// words).
#[must_use]
pub fn unaccounted(
    reading: &Reading<'_>,
    length: usize,
    ended: bool,
    declared: &[usize],
) -> Vec<Lost> {
    // Each stretch, whether a record cut short may come to it, and whether
    // a declaration excused it.
    let mut lost: Vec<(Lost, bool, bool)> = reading
        .damaged
        .iter()
        .map(|damaged| {
            let stretch = Lost {
                at: damaged.at,
                to: damaged.to,
                why: damaged.damage.why(),
            };
            (stretch, CUT_SHORT.contains(&damaged.damage), false)
        })
        .chain((ended && reading.pending > 0).then(|| {
            let stretch = Lost {
                at: length.saturating_sub(reading.pending),
                to: length,
                why: UNENDED,
            };
            (stretch, true, false)
        }))
        .collect();
    for &declared_at in declared {
        let from = reading
            .spans
            .iter()
            .map(|span| span.end)
            .take_while(|end| *end <= declared_at)
            .last()
            .unwrap_or(0);
        let until = next_boot(reading, from);
        if let Some((stretch, cut, excused)) = lost
            .iter_mut()
            .find(|(stretch, _, excused)| !*excused && stretch.at >= from)
            && *cut
            && stretch.to <= until
        {
            *excused = true;
        }
    }
    lost.into_iter()
        .filter(|(_, _, excused)| !excused)
        .map(|(stretch, _, _)| stretch)
        .collect()
}

/// Where the first boot after the one `from` lies in begins in the log
/// read as `reading`: the first booted line at or after `from` whose ID is
/// not the one the last booted line before `from` said -- any booted line
/// where none was said before it -- or the end of all where none is.
fn next_boot(reading: &Reading<'_>, from: usize) -> usize {
    let mut current: Option<&str> = None;
    for (span, line) in reading.spans.iter().zip(&reading.lines) {
        let Some(id) = line.strip_prefix(BOOTED) else {
            continue;
        };
        if span.start < from {
            current = Some(id);
        } else if current != Some(id) {
            return span.start;
        }
    }
    usize::MAX
}

#[cfg(test)]
mod tests {
    use super::{Lost, UNENDED, unaccounted};
    use crate::record::{Damage, encoded, read};

    /// `lines` as the daemon says them on its line: a record each.
    fn records(lines: &[&str]) -> Vec<u8> {
        lines
            .iter()
            .flat_map(|line| encoded(line).expect("short"))
            .collect()
    }

    /// The stretch from `at` to `to` that a record cut to a header comes to.
    fn header(at: usize, to: usize) -> Lost {
        Lost {
            at,
            to,
            why: Damage::Header.why(),
        }
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (what a declaration excuses, by kind and by where).
    /// The stretches a declared reset excuses: one a record cut short comes
    /// to, after the last record whole when it was declared, and before the
    /// next boot's first line -- never octets with no separator, nor a cut
    /// in a later boot, nor a second.
    #[test]
    fn a_declaration_excuses_a_cut_record_s_stretch_alone_and_within_its_boot() {
        let mut bytes = records(&["TESTD booted one", "TESTD ok a [b:1]"]);
        let declared = bytes.len();
        let cut = records(&["TESTD ok c [d:2]"]);
        let first_cut = bytes.len();
        bytes.extend_from_slice(&cut[..7]);
        let next_boot = bytes.len();
        bytes.extend_from_slice(&records(&["TESTD booted two", "TESTD ok e [f:3]"]));
        let second_cut = bytes.len();
        bytes.extend_from_slice(&cut[..7]);
        bytes.extend_from_slice(&records(&["TESTD booted three"]));
        let reading = read(&bytes);
        let both = [
            header(first_cut, next_boot),
            header(second_cut, second_cut + 7),
        ];
        assert_eq!(unaccounted(&reading, bytes.len(), true, &[]), both);
        assert_eq!(
            unaccounted(&reading, bytes.len(), true, &[declared]),
            [both[1]],
            "the first cut alone"
        );
        assert_eq!(
            unaccounted(&reading, bytes.len(), true, &[declared, declared]),
            [both[1]],
            "two resets, nothing said between: the next boot's cut is neither's"
        );
        // The second declared once the next boot began: its cut.
        let in_the_next_boot = next_boot + records(&["TESTD booted two"]).len();
        assert_eq!(
            unaccounted(&reading, bytes.len(), true, &[declared, in_the_next_boot]),
            []
        );
        // Octets with no separator are no record cut short.
        let mut stray = records(&["TESTD ok a [b:1]"]);
        let declared = stray.len();
        stray.extend_from_slice(b"[   15.1] a");
        stray.extend_from_slice(&records(&["TESTD ok c [d:2]"]));
        let reading = read(&stray);
        assert_eq!(
            unaccounted(&reading, stray.len(), false, &[declared]).len(),
            1
        );
    }

    /// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (a reset that cut nothing excuses no later damage).
    /// A reset declared in one boot that cut nothing, then a record whose
    /// checksum refuses it two boots later -- the line a test's negative
    /// assertion would pass on: lost, unexcused.
    #[test]
    fn a_reset_that_cut_nothing_excuses_no_damage_of_a_later_boot() {
        let mut bytes = records(&["TESTD booted one", "TESTD ok a [b:1]"]);
        let declared = bytes.len();
        bytes.extend_from_slice(&records(&["TESTD booted two", "TESTD booted three"]));
        let damaged = bytes.len();
        let mut failed = records(&["TESTD failed x [machine:1]"]);
        let last = failed.len() - 2;
        failed[last] ^= 1;
        bytes.extend_from_slice(&failed);
        bytes.extend_from_slice(&records(&["TESTD summary 1 answered, 1 failed"]));
        let reading = read(&bytes);
        assert!(!reading.said().contains("TESTD failed x"));
        assert_eq!(
            unaccounted(&reading, bytes.len(), false, &[declared]),
            [Lost {
                at: damaged,
                to: damaged + failed.len(),
                why: Damage::Checksum.why(),
            }]
        );
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a daemon started again within one boot).
    /// The daemon started again within its boot -- its booted line said
    /// again with the same ID -- begins no boot: a reset declared before
    /// it still excuses the cut after it, which ends at the next boot's.
    #[test]
    fn a_daemon_started_again_within_its_boot_begins_no_boot_of_a_declaration() {
        let cut = records(&["TESTD ok c [d:2]"]);
        let mut bytes = records(&["TESTD booted one", "TESTD ok a [b:1]"]);
        let declared = bytes.len();
        bytes.extend_from_slice(&records(&["TESTD booted one"]));
        let at = bytes.len();
        bytes.extend_from_slice(&cut[..7]);
        bytes.extend_from_slice(&records(&["TESTD booted two"]));
        let reading = read(&bytes);
        assert_eq!(
            unaccounted(&reading, bytes.len(), false, &[]),
            [header(at, at + 7)]
        );
        assert_eq!(unaccounted(&reading, bytes.len(), false, &[declared]), []);
    }

    /// Verifies: REQ-TEST-3. Technique: boundary. Oracle: specification (a declaration before its boot's booted line).
    /// Declared before the daemon of its boot said its booted line: the
    /// stretch it excuses ends before that line, so a cut after it, in the
    /// same boot, is no reset's.
    #[test]
    fn a_declaration_before_its_boot_s_first_line_excuses_nothing_after_that_line() {
        let cut = records(&["TESTD ok c [d:2]"]);
        let mut bytes = records(&["TESTD booted one", "TESTD ok a [b:1]"]);
        let at = bytes.len();
        bytes.extend_from_slice(&cut[..7]);
        bytes.extend_from_slice(&records(&["TESTD booted two"]));
        let reading = read(&bytes);
        assert_eq!(
            unaccounted(&reading, bytes.len(), false, &[0]),
            [header(at, at + 7)]
        );
        // Declared once it had said it: that boot's cut.
        assert_eq!(unaccounted(&reading, bytes.len(), false, &[at]), []);
    }

    /// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a pending end, by whether QEMU has ended).
    /// A record not whole at the end: nothing lost while QEMU runs; lost
    /// once it has ended, but where a reset declared after the last whole
    /// record excuses it.
    #[test]
    fn a_record_not_whole_at_the_end_is_lost_once_qemu_has_ended() {
        let whole = records(&["TESTD booted one", "TESTD ok a [b:1]"]);
        let mut bytes = whole.clone();
        bytes.extend_from_slice(&records(&["TESTD ok c [d:2]"])[..9]);
        let reading = read(&bytes);
        assert_eq!(unaccounted(&reading, bytes.len(), false, &[]), []);
        assert_eq!(
            unaccounted(&reading, bytes.len(), true, &[]),
            [Lost {
                at: whole.len(),
                to: bytes.len(),
                why: UNENDED,
            }]
        );
        assert_eq!(unaccounted(&reading, bytes.len(), true, &[whole.len()]), []);
        assert_eq!(
            Lost {
                at: 1,
                to: 2,
                why: UNENDED
            }
            .to_string(),
            format!("octets 1 to 2: {UNENDED}")
        );
    }
}
