// SPDX-License-Identifier: Apache-2.0

//! What a push cut short leaves of the system in the free slot, and how the
//! next push takes it up (roadmap M9.82): the bytes of the system part
//! written and synced before the connection was cut stay in the slot's
//! system partition, and the writer notes on the ESP which part they begin
//! and what they are ([`Prefix`], [`crate::esp::PREFIX`]). The next pass
//! that writes the same system into the same slot reads them back from the
//! disk, past the kernel's cache, holds them to what was noted, and asks
//! the administrator's command for the rest alone
//! ([`crate::source::Request::Part`]'s `from`) -- what an HTTP client does
//! with a `Range` and an `If-Range` (RFC 9110, sections 14.2 and 13.1.5).
//! Here the signed manifest is the validator: a part is taken up only
//! where the manifest holds it to the size and SHA-256 its beginning was
//! written for, whatever the version is called, and the whole part, its
//! beginning and its rest, is held to that SHA-256 as it was before -- the
//! slot to the root hash too. A rest that does not complete it is refused,
//! never stitched: the slot is cleared, and the next push writes the part
//! whole.
//!
//! The note is the ESP's, as the list of refused versions and the velocity
//! brake's ledger are: every machine that takes updates has one, the
//! writer alone writes it, and a restart reads it again. It is taken away
//! as a pass begins to write, so that one is taken up once at most; a
//! power cut, or a writer stopped from outside, leaves none, and the next
//! pass writes the part whole. Only the system is kept: the verity
//! partition carries the top block a slot is known by, which is there only
//! once the whole system beneath it is (decision 0067, step 3), and it is
//! cleared as before.

use atomos_cryptography::digest::Hashing;
use atomos_fat::medium::Medium;

use crate::machine::SlotName;
use crate::manifest::{Held, Part};

/// The first line of the note: what the text is. It carries no number: a
/// format of atomos's own names itself, and before 1.0 there is one form of
/// it (Q-535, decision 0082), as the manifest's first line does.
pub const FIRST_LINE: &str = "atomos-update-prefix";

/// The beginning of a system a push cut short, as the ESP notes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    /// The slot whose system partition holds it.
    pub slot: SlotName,
    /// The system it begins, as the manifest held it: its size and SHA-256.
    pub system: Held,
    /// How many of its bytes are written and synced, and their SHA-256 as
    /// they were handed over: fewer than the system's.
    pub written: Held,
}

atomos_error::error! {
    /// A note that does not read: what was expected, at which line.
    #[error("line {line} of the note of a system's beginning is not {expected}")]
    #[derive(Debug, PartialEq, Eq)]
    pub struct Unread {
        /// Its number, from one.
        pub line: usize,
        /// What was expected there.
        pub expected: &'static str,
    }
}

impl Prefix {
    /// Its text, as the ESP keeps it: the first line, the slot, the system
    /// as the manifest writes a part, and what of it is written, alike.
    #[must_use]
    pub fn text(&self) -> String {
        format!(
            "{FIRST_LINE}\nslot {}\n{} {} {}\nwritten {} {}\n",
            self.slot.word(),
            Part::System.word(),
            self.system.bytes,
            atomos_hexadecimal::encode(self.system.sha256),
            self.written.bytes,
            atomos_hexadecimal::encode(self.written.sha256)
        )
    }

    /// The note `text` says, as [`Prefix::text`] writes it and in no other
    /// spelling.
    ///
    /// # Errors
    ///
    /// [`Unread`] at the first line that is not the one expected.
    pub fn read(text: &[u8]) -> Result<Self, Unread> {
        let unread = |line, expected| Unread { line, expected };
        let text = std::str::from_utf8(text).map_err(|_| unread(1, "text"))?;
        let body = text
            .strip_suffix('\n')
            .ok_or(unread(1, "lines ended each"))?;
        let mut lines = body.split('\n');
        // Compared exactly: the former spelling with a number is refused.
        if lines.next() != Some(FIRST_LINE) {
            return Err(unread(1, FIRST_LINE));
        }
        let mut next = |line, word: &str, expected| {
            lines
                .next()
                .and_then(|said| said.strip_prefix(word))
                .and_then(|said| said.strip_prefix(' '))
                .ok_or(unread(line, expected))
        };
        let slot = next(2, "slot", "the slot, `slot a` or `slot b`").and_then(|word| {
            SlotName::read(word).ok_or(unread(2, "the slot, `slot a` or `slot b`"))
        })?;
        let expected = "the system's size and SHA-256, `system <bytes> <64 hexadecimal digits>`";
        let system = next(3, Part::System.word(), expected).and_then(|said| {
            crate::manifest::sized(said, Part::System.largest()).ok_or(unread(3, expected))
        })?;
        let expected = "what of it is written, `written <fewer bytes> <64 hexadecimal digits>`";
        let written = next(4, "written", expected).and_then(|said| {
            crate::manifest::sized(said, system.bytes - 1).ok_or(unread(4, expected))
        })?;
        if lines.next().is_some() {
            return Err(unread(5, "the note's end"));
        }
        Ok(Self {
            slot,
            system,
            written,
        })
    }

    /// Whether it begins `system` in `slot`: the next pass's to take up.
    #[must_use]
    pub fn begins(&self, slot: SlotName, system: Held) -> bool {
        self.slot == slot && self.system == system
    }
}

/// What of a part is in place before the source is asked for the rest: how
/// many of its bytes, and their SHA-256 so far, to be fed what follows.
#[derive(Debug, Clone)]
pub struct Begun {
    /// How many bytes.
    pub bytes: u64,
    /// Their SHA-256, fed them.
    pub hasher: Hashing,
}

impl Default for Begun {
    /// Nothing in place yet: no bytes, and the digest of a part's content
    /// fed none.
    fn default() -> Self {
        Self {
            bytes: 0,
            hasher: Hashing::content(),
        }
    }
}

/// The largest piece the writer reads or writes at once: a mebibyte.
pub const PIECE: usize = 1 << 20;

/// The bytes of `device` from `from` to `to` read in pieces and fed to
/// `hasher`, after what it was fed before: the SHA-256 so far. Read from
/// the disk past the kernel's cache where the device is opened so, as the
/// writer opens a slot's partition ([`crate::written::Partition`]).
///
/// # Errors
///
/// What the device said.
pub fn hashed_from_the_disk(
    device: &dyn Medium,
    (from, to): (u64, u64),
    mut hasher: Hashing,
) -> Result<Hashing, std::io::Error> {
    let mut buffer = vec![0u8; PIECE];
    let mut at = from;
    while at < to {
        let length = buffer
            .len()
            .min(usize::try_from(to - at).unwrap_or(usize::MAX));
        device.load(&mut buffer[..length], at)?;
        hasher.update(&buffer[..length]);
        at += length as u64;
    }
    Ok(hasher)
}

/// What `prefix` left in `device` taken up: its bytes read from the disk
/// past the cache and held to what was noted -- [`Begun`] with them where
/// they are, and none where the disk holds others, which the writer then
/// writes over from the start.
///
/// # Errors
///
/// What the device said.
pub fn taken_up(device: &dyn Medium, prefix: &Prefix) -> Result<Option<Begun>, std::io::Error> {
    let hasher = hashed_from_the_disk(device, (0, prefix.written.bytes), Hashing::content())?;
    Ok(
        (hasher.clone().finish() == prefix.written.sha256).then_some(Begun {
            bytes: prefix.written.bytes,
            hasher,
        }),
    )
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::digest::{Hashing, content};
    use atomos_fat::medium::{Medium, Source};

    use super::{Begun, Prefix, Unread, hashed_from_the_disk, taken_up};
    use crate::machine::SlotName;
    use crate::manifest::Held;

    /// A note of the first 100 of 1000 bytes of a system in slot B.
    fn noted() -> Prefix {
        Prefix {
            slot: SlotName::B,
            system: Held {
                bytes: 1000,
                sha256: [0xab; 32],
            },
            written: Held {
                bytes: 100,
                sha256: [0xcd; 32],
            },
        }
    }

    /// Verifies: REQ-UPDATE-218. Technique: syntax. Oracle: relation.
    #[test]
    fn a_note_is_written_as_the_manifest_writes_a_part_and_read_back_as_itself() {
        let prefix = noted();
        let text = prefix.text();
        assert_eq!(
            text,
            format!(
                "atomos-update-prefix\nslot b\nsystem 1000 {}\nwritten 100 {}\n",
                "ab".repeat(32),
                "cd".repeat(32)
            )
        );
        assert_eq!(Prefix::read(text.as_bytes()), Ok(prefix));
        assert!(prefix.begins(SlotName::B, prefix.system));
        // Another slot, or another system -- by its size or its hash.
        assert!(!prefix.begins(SlotName::A, prefix.system));
        for system in [
            Held {
                bytes: 1001,
                ..prefix.system
            },
            Held {
                sha256: [0xac; 32],
                ..prefix.system
            },
        ] {
            assert!(!prefix.begins(SlotName::B, system));
        }
    }

    /// Verifies: REQ-UPDATE-220. Technique: syntax. Oracle: specification.
    #[test]
    fn a_note_in_another_spelling_is_refused_at_its_line() {
        let text = noted().text();
        let refused = |changed: &str| Prefix::read(changed.as_bytes()).expect_err("refused");
        for (changed, line) in [
            // The former spelling, with a number, is no other form.
            (
                text.replacen("atomos-update-prefix", "atomos-update-prefix 1", 1),
                1,
            ),
            (text.replacen("atomos-update-prefix", "atomos-update", 1), 1),
            (text.replacen("slot b", "slot c", 1), 2),
            (text.replacen("slot b", "slot  b", 1), 2),
            (text.replacen("system 1000", "system 01000", 1), 3),
            (text.replacen("system 1000", "verity 1000", 1), 3),
            (text.replacen("system 1000", "system 0", 1), 3),
            (text.replacen("written 100", "written 1000", 1), 4),
            (text.replacen("written 100", "written 0", 1), 4),
            (text.replacen(&"cd".repeat(32), &"CD".repeat(32), 1), 4),
            (format!("{text}more\n"), 5),
            (text.trim_end().to_owned(), 1),
            ("atomos-update-prefix\nslot b\n".to_owned(), 3),
            (String::new(), 1),
        ] {
            let unread = refused(&changed);
            assert_eq!(unread.line, line, "{changed:?}: {unread}");
        }
        assert_eq!(
            Prefix::read(b"\xff\n"),
            Err(Unread {
                line: 1,
                expected: "text"
            })
        );
        assert_eq!(
            refused("atomos-update-prefix\nslot a\n").to_string(),
            "line 3 of the note of a system's beginning is not the system's size and SHA-256, \
             `system <bytes> <64 hexadecimal digits>`"
        );
        // A system of one byte has no beginning short of itself.
        let one = format!(
            "atomos-update-prefix\nslot a\nsystem 1 {}\nwritten 1 {}\n",
            "ab".repeat(32),
            "cd".repeat(32)
        );
        assert_eq!(refused(&one).line, 4);
    }

    /// A device of the bytes in `.0`, in memory.
    struct InMemory(std::sync::Mutex<Vec<u8>>);

    impl Source for InMemory {
        fn load(&self, bytes: &mut [u8], at: u64) -> std::io::Result<()> {
            let at = usize::try_from(at).expect("small");
            let held = self.0.lock().expect("held");
            let piece = held
                .get(at..at + bytes.len())
                .ok_or(std::io::ErrorKind::UnexpectedEof)?;
            bytes.copy_from_slice(piece);
            Ok(())
        }
    }

    impl Medium for InMemory {
        fn store(&self, bytes: &[u8], at: u64) -> std::io::Result<()> {
            let at = usize::try_from(at).expect("small");
            self.0.lock().expect("held")[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }

        fn settled(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Verifies: REQ-UPDATE-220. Technique: decision-table, fault-injection. Oracle: specification.
    #[test]
    fn what_a_push_left_is_taken_up_where_the_disk_holds_it_as_noted() {
        // Three mebibytes and a bit: read back in pieces, the last one short.
        let system: Vec<u8> = (0..3 * super::PIECE + 7)
            .map(|n| u8::try_from(n % 251).expect("small"))
            .collect();
        let device = InMemory(std::sync::Mutex::new(system.clone()));
        let written = 2 * super::PIECE as u64 + 3;
        let cut = usize::try_from(written).expect("small");
        let prefix = Prefix {
            written: Held {
                bytes: written,
                sha256: content(&system[..cut]),
            },
            ..noted()
        };
        let Begun { bytes, hasher } = taken_up(&device, &prefix).expect("read").expect("held");
        assert_eq!(bytes, written);
        // The hash goes on from the beginning: fed the rest, the whole's.
        let whole =
            hashed_from_the_disk(&device, (written, system.len() as u64), hasher).expect("read");
        assert_eq!(whole.finish(), content(&system));
        // A disk that holds other bytes than were noted: nothing taken up.
        device.0.lock().expect("held")[5] ^= 1;
        assert!(taken_up(&device, &prefix).expect("read").is_none());
        // One that cannot be read back so far is said.
        let short = Prefix {
            written: Held {
                bytes: system.len() as u64 + 1,
                ..prefix.written
            },
            ..prefix
        };
        assert!(taken_up(&device, &short).is_err());
        assert!(hashed_from_the_disk(&device, (0, 0), Hashing::content()).is_ok());
    }

    /// Verifies: REQ-UPDATE-220. Technique: syntax. Oracle: specification.
    ///
    /// The fuzz target's seeds: a note that reads, so that its runs start past
    /// every line, and one refused at its last.
    #[test]
    fn the_fuzzers_seeds_reach_the_note_s_last_line() {
        let seed = |name: &str| {
            std::fs::read(format!(
                "{}/../../fuzz/corpus/read_update_prefix/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed")
        };
        let noted = Prefix::read(&seed("noted.txt")).expect("a note");
        assert_eq!(noted.written.bytes, 314_572_800);
        assert_eq!(Prefix::read(&seed("whole.txt")).expect_err("whole").line, 4);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-UPDATE-220. Technique: property. Oracle: specification.
        #[test]
        fn any_bytes_read_as_a_note_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what is on the ESP panics on nothing.
            let _ = Prefix::read(&bytes);
        }

        /// Verifies: REQ-UPDATE-218. Technique: property. Oracle: relation.
        #[test]
        fn every_note_reads_back_as_itself(
            b in proptest::bool::ANY,
            system in 2u64..=crate::manifest::Part::System.largest(),
            written in 1u64..u64::MAX,
            digests in proptest::array::uniform2(proptest::array::uniform32(0u8..)),
        ) {
            let prefix = Prefix {
                slot: if b { SlotName::B } else { SlotName::A },
                system: Held { bytes: system, sha256: digests[0] },
                written: Held { bytes: 1 + written % (system - 1), sha256: digests[1] },
            };
            proptest::prop_assert_eq!(Prefix::read(prefix.text().as_bytes()), Ok(prefix));
        }
    }
}
