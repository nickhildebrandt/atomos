// SPDX-License-Identifier: Apache-2.0

// The messages of the machine record's copies the tests of `esp::record`
// hash, each beside its SHA-256: the bytes `Message::of` gives the head and
// body named above it, as hexadecimal -- the magic and the ESP's GUID; the
// generation, the anchor's flag and count and the body's length; the
// body -- and the digest taken of exactly those bytes by `sha256sum` (GNU
// coreutils), never by atomos's own code. So PID 1's reader is tested by
// digests no code of atomos computes, and the test of `machine_id` -- the
// one file the kernel's SHA-256 is granted to (ci/owners.tsv) -- holds the
// kernel's to every row. Included by both tests, a plain comment where
// rustc refuses an inner doc.

/// Each message, as hexadecimal, and its SHA-256, as `sha256sum` printed it.
pub(crate) const KNOWN: [(&str, &str); 13] = [
    // ESP [1; 16], generation 4; seal [0x0a; 3], master [0x0a; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000001010101010101010101010101010101",
            "040000000000000000000000000000000011000000",
            "0500030000000a0a0a0600020000000a0a",
        ),
        "3230014a46ffeaf90734e6947a8cdb7ca3273806f523bd0e1b0ffbed4f684704",
    ),
    // ESP [1; 16], generation 3; seal [0x0b; 3], master [0x0b; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000001010101010101010101010101010101",
            "030000000000000000000000000000000011000000",
            "0500030000000b0b0b0600020000000b0b",
        ),
        "38b430714079d8196d7209ba292c3e402c11ef0d099f81ff3556f57a7551ff19",
    ),
    // ESP [2; 16], generation 4; seal [0x0a; 3], master [0x0a; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000002020202020202020202020202020202",
            "040000000000000000000000000000000011000000",
            "0500030000000a0a0a0600020000000a0a",
        ),
        "a48735ca4956c02f9e07a4dd23ded3736adc6502b89e42149b1f2afa5ed8c0c7",
    ),
    // ESP [2; 16], generation 2; seal [0x0c; 3], master [0x0c; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000002020202020202020202020202020202",
            "020000000000000000000000000000000011000000",
            "0500030000000c0c0c0600020000000c0c",
        ),
        "9076568e8e36dd89286e8bff9e4af59f4fd216b138a0ae57c08ca1edc37a531a",
    ),
    // ESP [2; 16], generation 2; seal [0x0c; 3], master [0x0c; 2]; byte 60 flipped.
    (
        concat!(
            "61746f6d6f73207265636f72640a000002020202020202020202020202020202",
            "020000000000000000000000000000000011000000",
            "0500030000000c0d0c0600020000000c0c",
        ),
        "8d7d8df6504f284326423bc0685c460088a6d8090feb74efa2a49217516fd65d",
    ),
    // ESP [0; 16], generation 0; seal [0x00; 3], master [0x00; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000000000000000000000000000000000000",
            "000000000000000000000000000000000011000000",
            "0500030000000000000600020000000000",
        ),
        "30cbe881f31b3683eb14dfae01e2b2258be0acfc393d0eb1c4b443845354503b",
    ),
    // ESP [1; 16], generation 1; seal [0x01; 3], master [0x01; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000001010101010101010101010101010101",
            "010000000000000000000000000000000011000000",
            "0500030000000101010600020000000101",
        ),
        "2eaeb5bff1cefeb504d12b893b0ad87b9f94f801493f99ab1d72e7a0d2741dbd",
    ),
    // ESP [2; 16], generation 2; seal [0x02; 3], master [0x02; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000002020202020202020202020202020202",
            "020000000000000000000000000000000011000000",
            "0500030000000202020600020000000202",
        ),
        "a3821adc72d29bbd098ade4d32cdf45b9ffca78f442659d66d143349d1a6ac4f",
    ),
    // ESP [3; 16], generation 3; seal [0x03; 3], master [0x03; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000003030303030303030303030303030303",
            "030000000000000000000000000000000011000000",
            "0500030000000303030600020000000303",
        ),
        "1e789c0101e6b9c28e0c2a5259c7c982984bd9d7901b5cb03e047e6842dfcfaf",
    ),
    // ESP [4; 16], generation 4; seal [0x04; 3], master [0x04; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000004040404040404040404040404040404",
            "040000000000000000000000000000000011000000",
            "0500030000000404040600020000000404",
        ),
        "7eb6e1191163bcfbfeabe07f0d4fe6239d5a069a4c66e94a0a9431fc65c70948",
    ),
    // ESP [5; 16], generation 5; seal [0x05; 3], master [0x05; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000005050505050505050505050505050505",
            "050000000000000000000000000000000011000000",
            "0500030000000505050600020000000505",
        ),
        "a6ab01f7441b51bdc67897b4e0be275269c2b4682ac82857d8514c39f943f3bf",
    ),
    // ESP [6; 16], generation 6; seal [0x06; 3], master [0x06; 2].
    (
        concat!(
            "61746f6d6f73207265636f72640a000006060606060606060606060606060606",
            "060000000000000000000000000000000011000000",
            "0500030000000606060600020000000606",
        ),
        "0cd5f0c29cc239140642618eabc9ef632a4776c6312dc0af752dbfede1c3f5a4",
    ),
    // ESP [1; 16], generation 1; seal [0x01; 3], master [0x01; 2]; byte 60 flipped.
    (
        concat!(
            "61746f6d6f73207265636f72640a000001010101010101010101010101010101",
            "010000000000000000000000000000000011000000",
            "0500030000000100010600020000000101",
        ),
        "fbf24b5bf4273e0dd1b432f8a5e9a7d227db57bc22ee32a435bacb0059bd04a0",
    ),
];

/// The bytes `hexadecimal` spells, two digits a byte.
pub(crate) fn bytes_of(hexadecimal: &str) -> Vec<u8> {
    hexadecimal
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII");
            u8::from_str_radix(pair, 16).expect("two hexadecimal digits")
        })
        .collect()
}
