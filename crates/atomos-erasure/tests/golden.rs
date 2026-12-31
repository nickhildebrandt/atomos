// SPDX-License-Identifier: Apache-2.0

//! The codec's golden vectors, kept for as long as data coded by it exists
//! (roadmap M23.9): every coefficient of its generators for up to sixteen
//! data shards and four parity shards; the CRC-32 of the generator of the
//! widest shape of every count of data shards, `(k, 256 - k)`, whose rows
//! hold every narrower shape's of that `k` (the prefix), so that every
//! shape the codec builds is kept; and every byte of the parity shards of
//! each scheme the S3 uses for one block of data. A codec computes these
//! bytes for ever: a change that moves one is a new codec, never a new
//! blessing of this file, and `ATOMOS_BLESS=1` writes only lines the file
//! does not hold yet, refusing to change one it holds.
//!
//! The data is `common::bytes(SEED, shard, BLOCK)`, written out in the
//! file's own header so that the vectors outlive this code. What is
//! blessed is read back against the reference (`common`), so that it is
//! also what the definition computes.

mod common;

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use atomos_checksum::IEEE;
use atomos_erasure::{BLOCK, Code, Codec};

/// The seed of the golden data.
const SEED: u64 = 0x0a70_0500_e4a5_0e00;

/// The shapes whose parity bytes are kept: 1+1, the scheme table's, and
/// the one offered for HDD clusters (s3-placement §5.1, question 1).
const PARITY_SHAPES: [(usize, usize); 10] = [
    (1, 1),
    (2, 1),
    (3, 1),
    (4, 1),
    (5, 1),
    (5, 2),
    (6, 2),
    (7, 2),
    (8, 2),
    (12, 3),
];

/// The file's header: what each kind of line holds, and the data.
const HEADER: &str = "\
# The golden vectors of atomos-erasure's codec 1, Cauchy Reed-Solomon over
# GF(2^8) (0x11d) in its XOR form: kept for as long as data coded by it
# exists; a line is never changed, only added.
# The generator: the entry of parity row j for data shard i is
# 1 / (x_j xor y_i) in the field, x_j = k + j as an integer (at most
# 255), y_i = i; column i is then multiplied by k xor i, so that row 0 is
# all ones, and each row by the nonzero element c that makes the bits set
# in the products c * e * 2^b, over the row's entries e and b = 0 to 7,
# fewest, the smallest such c where several do.
# A shard is blocks of 4096 bytes, each eight packets of 512 bytes: bit b
# of a block's symbol s is bit s mod 8 of byte s div 8 of packet b, and
# parity symbol s of shard j is the field's sum over i of row j's
# coefficient i times data shard i's symbol s.
# `generator <k> <m> <hex>`: the parity rows, row by row, each coefficient
# a byte.
# `widest <k> <m> <crc>`: the CRC-32 (IEEE 802.3) of the parity rows of the
# widest shape of k data shards, m = 256 - k, row by row, as eight
# hexadecimal digits; its first rows are every narrower m's.
# `parity <k> <m> <j> <hex>`: parity shard j of one block of 4096 bytes of
# data. Data shard i is SplitMix64 from the state 0x0a700500e4a50e00 xor
# (i << 32), one byte a step: the state is added 0x9e3779b97f4a7c15 (mod
# 2^64), z = the state, z = (z xor z >> 30) * 0xbf58476d1ce4e5b9, z = (z xor
# z >> 27) * 0x94d049bb133111eb (each mod 2^64), and the byte is the low
# eight bits of z xor z >> 31.
";

/// The golden file.
fn file() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/codec/vectors.txt")
}

/// The codec's generator of `k` and `m`, read through one encoding: data
/// shard `i` is one at byte `i` of its first block's packet 0 and nought
/// elsewhere, so that the symbol at bit 0 of byte `i` of the packets is
/// shard `i`'s alone, and in parity shard `j` it is the coefficient of
/// row `j`, its bit `b` bit 0 of byte `i` of packet `b`.
fn coefficients(k: usize, m: usize) -> Vec<u8> {
    let code = Code::new(Codec::CauchyReedSolomon, k, m).expect("a shape of the codec");
    let packet = BLOCK / 8;
    let shards: Vec<Vec<u8>> = (0..k)
        .map(|data| {
            let mut shard = vec![0_u8; BLOCK];
            shard[data] = 1;
            shard
        })
        .collect();
    let inputs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
    let mut parity = vec![vec![0_u8; BLOCK]; m];
    let mut outputs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    code.encode(&inputs, &mut outputs).expect("framed shards");
    parity
        .iter()
        .flat_map(|shard| {
            (0..k).map(move |data| {
                (0..8).fold(0, |coefficient, bit| {
                    coefficient | (shard[bit * packet + data] & 1) << bit
                })
            })
        })
        .collect()
}

/// The parity shards the codec makes of the golden data of `k` and `m`.
fn parity(k: usize, m: usize) -> Vec<Vec<u8>> {
    let code = Code::new(Codec::CauchyReedSolomon, k, m).expect("a shape of the codec");
    let data: Vec<Vec<u8>> = (0..k)
        .map(|shard| common::bytes(SEED, shard, BLOCK))
        .collect();
    let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let mut parity = vec![vec![0_u8; BLOCK]; m];
    let mut outputs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    code.encode(&inputs, &mut outputs).expect("framed shards");
    parity
}

/// The file's text as the codec computes it.
fn computed() -> String {
    let mut text = String::from(HEADER);
    let written = "a String takes every write";
    for k in 1..=16 {
        writeln!(
            text,
            "generator {k} 4 {}",
            atomos_hexadecimal::encode(coefficients(k, 4))
        )
        .expect(written);
    }
    for k in 1..=255 {
        let digest = IEEE.checksum(&coefficients(k, 256 - k));
        writeln!(text, "widest {k} {} {digest:08x}", 256 - k).expect(written);
    }
    for (k, m) in PARITY_SHAPES {
        for (j, shard) in parity(k, m).iter().enumerate() {
            writeln!(
                text,
                "parity {k} {m} {j} {}",
                atomos_hexadecimal::encode(shard)
            )
            .expect(written);
        }
    }
    text
}

/// Verifies: REQ-ERASURE-16. Technique: exhaustive (the widest shape of
/// every count of data shards), partition (every scheme of the S3).
/// Oracle: approved -- the kept vectors, byte for byte.
#[test]
fn the_codec_computes_every_byte_its_golden_vectors_keep() {
    let computed = computed();
    // A kept line is never changed, only added: where the computed vectors
    // do not begin with the kept ones, the test fails before anything is
    // written, blessing too.
    atomos_testkit::golden::held_by(file(), &computed, |kept| {
        assert!(
            computed.as_bytes().starts_with(kept),
            "a kept vector changed: that is a new codec, never a new blessing"
        );
        None
    });
}

/// Verifies: REQ-ERASURE-16. Technique: differential. Oracle: reference --
/// the kept vectors are what the definition computes: each generator and
/// each widest generator's CRC-32 the reference's, and each parity shard
/// the reference's encoding of the data, which is the header's.
#[test]
fn the_golden_vectors_are_the_definition_s() {
    let kept = fs::read_to_string(file()).expect("the golden file, written with ATOMOS_BLESS=1");
    assert!(kept.starts_with(HEADER));
    let mut read = 0;
    for line in kept.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        let number = |place: usize| -> usize { fields[place].parse().expect("a count") };
        match fields[0] {
            "generator" => {
                let (k, m) = (number(1), number(2));
                let rows: Vec<u8> = common::generator(k, m).concat();
                assert_eq!(
                    fields[3],
                    atomos_hexadecimal::encode(&rows),
                    "generator ({k}, {m})"
                );
            }
            "widest" => {
                let (k, m) = (number(1), number(2));
                let rows: Vec<u8> = common::generator(k, m).concat();
                let digest = format!("{:08x}", IEEE.checksum(&rows));
                assert_eq!(fields[3], digest, "widest ({k}, {m})");
            }
            "parity" => {
                let (k, m, j) = (number(1), number(2), number(3));
                let data: Vec<Vec<u8>> = (0..k)
                    .map(|shard| common::bytes(SEED, shard, BLOCK))
                    .collect();
                assert_eq!(
                    fields[4],
                    atomos_hexadecimal::encode(&common::encode(&data, m)[j]),
                    "parity ({k}, {m}) {j}"
                );
            }
            other => panic!("a line of kind {other}"),
        }
        read += 1;
    }
    let parity_lines: usize = PARITY_SHAPES.iter().map(|(_, m)| m).sum();
    assert_eq!(read, 16 + 255 + parity_lines);
}
