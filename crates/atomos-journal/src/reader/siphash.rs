// SPDX-License-Identifier: Apache-2.0

//! SipHash-2-4 (Aumasson and Bernstein, a fast short-input PRF, 2012), as
//! journald keys the hash tables of a file whose header says
//! `HEADER_INCOMPATIBLE_KEYED_HASH`: the key is the file's own identity
//! (`file_id`), the input a data object's payload unpacked
//! (`journal_file_hash_data`, systemd's `siphash24`). Two rounds per
//! eight bytes of input, four to finish, the input's length in its last
//! byte.

/// One round of the hash's mixing of its four words.
fn round(state: &mut [u64; 4]) {
    state[0] = state[0].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(13) ^ state[0];
    state[0] = state[0].rotate_left(32);
    state[2] = state[2].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(16) ^ state[2];
    state[0] = state[0].wrapping_add(state[3]);
    state[3] = state[3].rotate_left(21) ^ state[0];
    state[2] = state[2].wrapping_add(state[1]);
    state[1] = state[1].rotate_left(17) ^ state[2];
    state[2] = state[2].rotate_left(32);
}

/// The at most eight bytes of `bytes`, little-endian, as a word: the key's
/// halves and the input's last block.
fn word(bytes: &[u8]) -> u64 {
    let mut block = [0u8; 8];
    block[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(block)
}

/// SipHash-2-4 of `input` under `key`.
pub(crate) fn siphash24(key: &[u8; 16], input: &[u8]) -> u64 {
    let (k0, k1) = (word(&key[..8]), word(&key[8..]));
    let mut state = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (blocks, rest) = input.as_chunks::<8>();
    for block in blocks {
        let block = u64::from_le_bytes(*block);
        state[3] ^= block;
        round(&mut state);
        round(&mut state);
        state[0] ^= block;
    }
    // The last block: what is left, and the input's length in its top byte.
    let last = word(rest) | ((input.len() as u64) << 56);
    state[3] ^= last;
    round(&mut state);
    round(&mut state);
    state[0] ^= last;
    state[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut state);
    }
    state[0] ^ state[1] ^ state[2] ^ state[3]
}

#[cfg(test)]
mod tests {
    use super::siphash24;

    /// The key of the paper's and the reference implementation's vectors:
    /// the bytes 0 to 15.
    fn counting_key() -> [u8; 16] {
        std::array::from_fn(|index| u8::try_from(index).expect("a byte"))
    }

    /// The input of length `length` the vectors hash: the bytes 0 to
    /// `length` - 1.
    fn counting_input(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| u8::try_from(index).expect("a byte"))
            .collect()
    }

    #[test]
    fn the_paper_s_example_hashes_to_its_published_value() {
        // Appendix A of the paper: the 15 bytes 0 to 14 under the key 0
        // to 15.
        assert_eq!(
            siphash24(&counting_key(), &counting_input(15)),
            0xa129_ca61_49be_45e5
        );
    }

    #[test]
    fn the_reference_vectors_of_every_last_block_length_hash_as_published() {
        // `vectors.h` of the reference implementation (vectors_sip64),
        // read as little-endian words: inputs of 0 to 8 bytes, every
        // length of the last block and the first full one.
        let published = [
            0x726f_db47_dd0e_0e31,
            0x74f8_39c5_93dc_67fd,
            0x0d6c_8009_d9a9_4f5a,
            0x8567_6696_d7fb_7e2d,
            0xcf27_94e0_2771_87b7,
            0x1876_5564_cd99_a68d,
            0xcbc9_466e_58fe_e3ce,
            0xab02_00f5_8b01_d137,
            0x93f5_f579_9a93_2462,
        ];
        for (length, expected) in published.into_iter().enumerate() {
            assert_eq!(
                siphash24(&counting_key(), &counting_input(length)),
                expected,
                "{length} bytes"
            );
        }
    }
}
