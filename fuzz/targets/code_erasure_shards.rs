// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-ERASURE-14, REQ-ERASURE-17, REQ-ERASURE-18, REQ-ERASURE-19, REQ-ERASURE-20. Technique: property. Oracle: invariant.
//! The erasure codec's parameters and its framing of shards (roadmap
//! M23.9; §7: every parser boundary): a codec's identifier as a blob's
//! record keeps it, a shape of data and parity shards, the shards' count
//! and lengths, and which shards a reconstruction is handed and asked for,
//! as a gateway or a storage daemon hands them on from what a peer sent.
//! Whatever the bytes are, the codec refuses them by the error their
//! fault names or codes them -- never a crash -- and what it codes holds:
//! parity 0 is the exclusive or of the data, and every shard a
//! reconstruction makes is the shard encoded.
//!
//! The input, structured: byte 0 the codec's identifier, bytes 1 and 2
//! the data and parity shards, byte 3 the shards' length (its high bit set:
//! eight bytes times the rest, a multiple of a block only at nought; else
//! that many blocks, nought or one), byte 4 a shard made a block longer
//! to the encoding (its index below the shards, else none), byte 5 what
//! is handed amiss, a bit each: the first two present shards exchanged, a
//! data shard fewer, a parity shard more, an index beyond the code
//! wanted, a present shard wanted first, a present shard fewer to the
//! decoder, a wanted shard named twice, and one shard handed to the
//! decoder longer -- byte 4 modulo the present and wanted shards its
//! place among them, present first, longer by eight bytes where byte 4's
//! high bit is set, else by a block; bytes 6 to 37 a mask of the present
//! shards, the first k it sets, the rest wanted; and the rest of the
//! input the data.
//! Every refusal is held to the error the specification names. A valid
//! shape of more than 24 shards is left uncoded: building its schedule
//! costs more than a run may, and the crate's tests code every shape to
//! the field's widest.

use atomos_erasure::{BLOCK, Code, Codec, Error, Role};

/// The most shards a run codes.
const MOST_CODED: usize = 24;

/// One run.
fn exercise(input: &[u8]) {
    let byte = |place: usize| input.get(place).copied().unwrap_or(0);
    let identifier = byte(0);
    let codec = match Codec::try_from(identifier) {
        Ok(codec) => codec,
        Err(error) => {
            assert_eq!(error, Error::Codec { identifier });
            return;
        }
    };
    assert_eq!(codec.identifier(), identifier);
    let (k, m) = (usize::from(byte(1)), usize::from(byte(2)));
    let room = k >= 1 && m >= 1 && k + m <= 256;
    if room && k + m > MOST_CODED {
        return;
    }
    let code = match Code::new(codec, k, m) {
        Ok(code) => code,
        Err(error) => {
            assert!(!room, "({k}, {m}) refused: {error}");
            assert_eq!(
                error,
                Error::Shape {
                    data_shards: k,
                    parity_shards: m
                }
            );
            return;
        }
    };
    assert!(room);
    let n = k + m;
    let length = if byte(3) & 0x80 != 0 {
        usize::from(byte(3) & 0x7f) * 8
    } else {
        usize::from(byte(3) % 2) * BLOCK
    };
    let longer = usize::from(byte(4));
    let amiss = |bit: u8| byte(5) >> bit & 1 == 1;
    let payload = input.get(38..).unwrap_or(&[]);
    let mut shards: Vec<Vec<u8>> = (0..n)
        .map(|shard| {
            let own = if shard == longer {
                length + BLOCK
            } else {
                length
            };
            (0..own)
                .map(|place| {
                    payload
                        .get((shard * 131 + place) % payload.len().max(1))
                        .copied()
                        .unwrap_or(0)
                })
                .collect()
        })
        .collect();
    let (data, parity) = shards.split_at_mut(k);
    let handed_data = if amiss(1) { k - 1 } else { k };
    let mut extra = vec![0_u8; length];
    let inputs: Vec<&[u8]> = data[..handed_data].iter().map(Vec::as_slice).collect();
    let mut outputs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    if amiss(2) {
        outputs.push(&mut extra);
    }
    let encoded = code.encode(&inputs, &mut outputs);
    let first = if longer == 0 { length + BLOCK } else { length };
    let unlike = (0..n).find(|&shard| shard != 0 && (shard == longer) != (longer == 0));
    let expected = if amiss(1) {
        Err(Error::Shards {
            role: Role::Data,
            given: k - 1,
            expected: k,
        })
    } else if amiss(2) {
        Err(Error::Shards {
            role: Role::Parity,
            given: m + 1,
            expected: m,
        })
    } else if !first.is_multiple_of(BLOCK) {
        Err(Error::Alignment { length: first })
    } else if let Some(shard) = unlike {
        Err(Error::Length {
            shard,
            length: if shard == longer {
                length + BLOCK
            } else {
                length
            },
            expected: first,
        })
    } else {
        Ok(())
    };
    assert_eq!(
        encoded, expected,
        "({k}, {m}) of {length} bytes, shard {longer} longer"
    );
    if encoded.is_err() {
        return;
    }
    for place in 0..length {
        let exclusive_or = data.iter().fold(0, |sum, shard| sum ^ shard[place]);
        assert_eq!(parity[0][place], exclusive_or);
    }
    let mask = |shard: usize| byte(6 + shard / 8) >> (shard % 8) & 1 == 1;
    let mut present: Vec<usize> = (0..n).filter(|&shard| mask(shard)).take(k).collect();
    let mut wanted: Vec<usize> = (0..n).filter(|shard| !present.contains(shard)).collect();
    if amiss(0) && present.len() > 1 {
        present.swap(0, 1);
    }
    if amiss(3) {
        wanted.push(n);
    }
    if amiss(4) && !present.is_empty() {
        wanted.insert(0, present[0]);
    }
    if amiss(6) && !wanted.is_empty() {
        wanted.push(wanted[0]);
    }
    let expected = if present.len() != k {
        Some(Error::Shards {
            role: Role::Present,
            given: present.len(),
            expected: k,
        })
    } else if amiss(3) {
        Some(Error::Index {
            index: n,
            shards: n,
        })
    } else if amiss(0) && k > 1 {
        Some(Error::Order { index: present[1] })
    } else if amiss(6) && !wanted.is_empty() {
        Some(Error::Repeated { index: wanted[0] })
    } else {
        None
    };
    let decoder = code.decoder(&present, &wanted);
    assert_eq!(
        decoder.as_ref().err().copied(),
        expected,
        "{present:?} {wanted:?}"
    );
    let Ok(decoder) = decoder else {
        return;
    };
    let handed_present = if amiss(5) { k - 1 } else { k };
    let handed: Vec<usize> = present.iter().chain(&wanted).copied().collect();
    let lengthened = amiss(7).then(|| usize::from(byte(4)) % handed.len());
    let more = if byte(4) & 0x80 != 0 { 8 } else { BLOCK };
    let own = |place: usize| {
        if lengthened == Some(place) {
            length + more
        } else {
            length
        }
    };
    let held: Vec<Vec<u8>> = present[..handed_present]
        .iter()
        .enumerate()
        .map(|(place, &shard)| {
            let mut bytes = shards[shard].clone();
            bytes.resize(own(place), 0);
            bytes
        })
        .collect();
    let inputs: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
    let mut made: Vec<Vec<u8>> = (0..wanted.len())
        .map(|place| vec![0_u8; own(k + place)])
        .collect();
    let mut outputs: Vec<&mut [u8]> = made.iter_mut().map(Vec::as_mut_slice).collect();
    let decoded = decoder.decode(&inputs, &mut outputs);
    let first = own(0);
    let expected = if amiss(5) {
        Err(Error::Shards {
            role: Role::Present,
            given: k - 1,
            expected: k,
        })
    } else if !first.is_multiple_of(BLOCK) {
        Err(Error::Alignment { length: first })
    } else if let Some(place) = (1..handed.len()).find(|&place| own(place) != first) {
        Err(Error::Length {
            shard: handed[place],
            length: own(place),
            expected: first,
        })
    } else {
        Ok(())
    };
    assert_eq!(
        decoded, expected,
        "{present:?} {wanted:?} of {length} bytes, place {lengthened:?} {more} longer"
    );
    if decoded.is_err() {
        assert!(
            made.iter().flatten().all(|&byte| byte == 0),
            "a refused reconstruction wrote"
        );
        return;
    }
    for (shard, bytes) in wanted.iter().zip(&made) {
        assert_eq!(*bytes, shards[*shard], "shard {shard} from {present:?}");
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
        eprintln!("code_erasure_shards: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
