// SPDX-License-Identifier: Apache-2.0

//! A pack's index, version 2, and the header of an object in a pack, as
//! the build script of atomos-version reads them to find a commit (decision
//! 0068): the fan-out table, the names in order, the offsets small and
//! large, the checksum; a kind, a length, a delta's base.

//!
//! A pack's index ends in the SHA-1 of what is before it, which the reader
//! holds it to before it reads a name: each input is read as it is, and
//! with its checksum made again, so that a mutation reaches the fan-out
//! table, the names and the offsets behind it.

/// One run.
fn exercise(data: &[u8]) {
    index(data);
    if let Some(end) = data.len().checked_sub(20) {
        let mut sealed = data.to_vec();
        let checksum = openssl::sha::sha1(&data[..end]);
        sealed[end..].copy_from_slice(&checksum);
        index(&sealed);
    }
    if let Ok((_, used)) = atomos_revision::pack::Header::read(data) {
        assert!(used <= data.len(), "a header longer than its bytes");
    }
}

/// One index: every name it holds is found where it says.
fn index(data: &[u8]) {
    if let Ok(index) = atomos_revision::pack::Index::read(data) {
        // The names start after the header and the fan-out table.
        let count = data
            .get(8 + 255 * 4..8 + 256 * 4)
            .map_or(0, |word| u32::from_be_bytes([word[0], word[1], word[2], word[3]]));
        for at in 0..usize::try_from(count).unwrap_or(0) {
            let start = 8 + 256 * 4 + at * 20;
            let mut name = [0u8; 20];
            name.copy_from_slice(&data[start..start + 20]);
            assert!(index.offset(&name).is_some(), "a name the index holds is not found");
        }
    }
}

/// Under AFL — `cargo afl build` sets this — the loop is AFL's.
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
        eprintln!("read_pack_index: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
