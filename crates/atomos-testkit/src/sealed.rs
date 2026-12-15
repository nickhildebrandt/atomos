// SPDX-License-Identifier: Apache-2.0

//! A sealed journal file changed where only its seal notices (Q-439): the
//! breaker the oracle and the booted machine's test both use.
//!
//! A byte of an entry's text changed is caught by the file's own hash of
//! that text as surely as by its seal, so a verification that fails it
//! proves nothing about the seal. The lowest bit of an entry's wall-clock
//! time is covered by the seal alone: `journalctl` still reads the entry,
//! a microsecond off, and `journalctl --verify` with the key fails the file
//! at the tag that seals it, saying `Tag failed verification`. The entry is
//! the file's second, so that neither its head nor its tail -- each also
//! named in the file's header -- is the one changed.

/// What `journalctl --verify` says where a tag -- the seal -- does not
/// hold.
pub const TAG_FAILED: &str = "Tag failed verification";

/// A script for `sh` that flips the lowest bit of the wall-clock time of the
/// second entry of the journal file `file`, read from its first entry
/// array (`journal-def.h`: the array's offset at 176 of the header; the
/// array's items after its 24 bytes of object header and next offset, of
/// four bytes each where the header's incompatible flags say `COMPACT`,
/// eight otherwise; an entry's wall-clock time 24 bytes into it), and
/// prints the time it now says, in microseconds -- with `od` and `dd`
/// alone, which every image carries.
#[must_use]
pub fn realtime_flipped(file: &str) -> String {
    format!(
        "file='{file}'; \
         field() {{ od -An -tu\"$2\" -j \"$1\" -N \"$2\" \"$file\" | tr -d ' '; }}; \
         array=$(field 176 8) && flags=$(field 12 4) || exit 1; \
         if [ $((flags & 16)) -ne 0 ]; then entry=$(field $((array + 28)) 4); \
         else entry=$(field $((array + 32)) 8); fi; \
         at=$((entry + 24)); was=$(field \"$at\" 1); \
         printf \"\\\\$(printf %o $((was ^ 1)))\" | dd of=\"$file\" bs=1 seek=\"$at\" \
         conv=notrunc 2>/dev/null && field \"$at\" 8"
    )
}

/// `key`, a verification key as `journalctl --setup-keys` prints it, with
/// another seed and the same epochs: a key of another pair, which verifies
/// nothing the first sealed.
///
/// # Panics
///
/// Where `key` has no `/` between its seed and its epochs.
#[must_use]
pub fn another_key(key: &str) -> String {
    let (seed, epochs) = key.split_once('/').expect("a seed and its epochs");
    let other = if seed.starts_with("000000") {
        "ffffff-ffffff-ffffff-ffffff"
    } else {
        "000000-000000-000000-000001"
    };
    format!("{other}/{epochs}")
}

#[cfg(test)]
mod tests {
    use super::{another_key, realtime_flipped};

    #[test]
    fn the_script_reads_the_first_entry_array_and_writes_one_byte_of_the_named_file() {
        let script = realtime_flipped("/v/system@1.journal");
        assert!(
            script.starts_with("file='/v/system@1.journal'; "),
            "{script}"
        );
        for part in [
            "field 176 8",
            "field 12 4",
            "flags & 16",
            "array + 28)) 4",
            "array + 32)) 8",
            "entry + 24",
            "was ^ 1",
            "printf \"\\\\$(printf %o",
            "bs=1 seek=\"$at\" conv=notrunc",
        ] {
            assert!(script.contains(part), "{part} in {script}");
        }
    }

    #[test]
    fn another_key_has_another_seed_and_the_same_epochs() {
        assert_eq!(
            another_key("3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900"),
            "000000-000000-000000-000001/1e78e5-35a4e900"
        );
        assert_eq!(
            another_key("000000-000000-000000-000001/1e78e5-35a4e900"),
            "ffffff-ffffff-ffffff-ffffff/1e78e5-35a4e900"
        );
    }
}
