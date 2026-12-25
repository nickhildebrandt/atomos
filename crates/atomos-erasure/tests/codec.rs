// SPDX-License-Identifier: Apache-2.0

//! The codec through its surface: what it encodes held to the reference
//! (`common`), every `k` of a code's shards giving back the others, the
//! parity of a narrower shape a prefix of a wider one's, and each refusal
//! of a shape, a codec and a framing.

mod common;

use atomos_erasure::{BLOCK, Code, Codec, Error, Role};
use proptest::prelude::*;
use proptest::sample::subsequence;

/// The shapes the scheme table uses (s3-placement §5.1) and the one it
/// offers for HDD clusters from sixteen servers.
const SCHEMES: [(usize, usize); 9] = [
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

/// The code of `k` and `m`, which the tests' shapes all have.
fn code(k: usize, m: usize) -> Code {
    Code::new(Codec::CauchyReedSolomon, k, m).expect("a shape of the codec")
}

/// The data shards of a test, and the parity the codec makes of them.
fn encoded(code: &Code, seed: u64, length: usize) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let data: Vec<Vec<u8>> = (0..code.data_shards())
        .map(|shard| common::bytes(seed, shard, length))
        .collect();
    let mut parity = vec![vec![0xa5; length]; code.parity_shards()];
    let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let mut outputs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
    code.encode(&inputs, &mut outputs).expect("framed shards");
    (data, parity)
}

/// The shards `wanted` made by the codec from `present` of `shards`.
fn decoded(code: &Code, shards: &[Vec<u8>], present: &[usize], wanted: &[usize]) -> Vec<Vec<u8>> {
    let decoder = code.decoder(present, wanted).expect("k shards in order");
    let inputs: Vec<&[u8]> = present
        .iter()
        .map(|&shard| shards[shard].as_slice())
        .collect();
    let mut made = vec![vec![0x3c; shards[0].len()]; wanted.len()];
    let mut outputs: Vec<&mut [u8]> = made.iter_mut().map(Vec::as_mut_slice).collect();
    decoder
        .decode(&inputs, &mut outputs)
        .expect("framed shards");
    made
}

/// Verifies: REQ-ERASURE-14. Technique: exhaustive. Oracle: relation --
/// every shard made again from every set of `k` others is the shard
/// encoded, for every shape up to 12 data and 4 parity shards.
#[test]
fn every_k_of_every_small_code_s_shards_give_back_all_of_them() {
    for k in 1..=12 {
        for m in 1..=4 {
            let code = code(k, m);
            let (data, parity) = encoded(&code, 0x5eed ^ (k * 16 + m) as u64, BLOCK);
            let shards: Vec<Vec<u8>> = data.into_iter().chain(parity).collect();
            let all: Vec<usize> = (0..k + m).collect();
            for mask in 0_u32..1 << (k + m) {
                if mask.count_ones() as usize != k {
                    continue;
                }
                let present: Vec<usize> = all
                    .iter()
                    .copied()
                    .filter(|shard| mask >> shard & 1 == 1)
                    .collect();
                let made = decoded(&code, &shards, &present, &all);
                assert!(made == shards, "({k}, {m}) from {present:?}");
            }
        }
    }
}

/// Verifies: REQ-ERASURE-12, REQ-ERASURE-13. Technique: partition (every
/// scheme). Oracle: specification -- parity 0 the exclusive or of the
/// data shards, which the encoding leaves as they were.
#[test]
fn the_first_parity_shard_of_every_scheme_is_the_exclusive_or_of_its_data() {
    for (k, m) in SCHEMES {
        let code = code(k, m);
        let (data, parity) = encoded(&code, 7, 3 * BLOCK);
        let exclusive_or: Vec<u8> = (0..3 * BLOCK)
            .map(|place| data.iter().fold(0, |sum, shard| sum ^ shard[place]))
            .collect();
        assert_eq!(parity[0], exclusive_or, "({k}, {m})");
        for (shard, bytes) in data.iter().enumerate() {
            assert_eq!(
                *bytes,
                common::bytes(7, shard, 3 * BLOCK),
                "data shard {shard} kept"
            );
        }
    }
}

/// Verifies: REQ-ERASURE-15. Technique: metamorphic. Oracle: relation --
/// the parity of (k, m) is the first m parity shards of (k, m + 1), for
/// every k of the scheme table and every m up to four, and at the field's
/// widest shapes.
#[test]
fn a_parity_shard_added_leaves_every_parity_shard_before_it_as_it_was() {
    let mut shapes: Vec<(usize, usize)> = (1..=12)
        .flat_map(|k| (1..=3).map(move |m| (k, m)))
        .collect();
    shapes.extend([(1, 254), (128, 127), (254, 1)]);
    for (k, m) in shapes {
        let (_, narrow) = encoded(&code(k, m), 11, BLOCK);
        let (_, wide) = encoded(&code(k, m + 1), 11, BLOCK);
        assert_eq!(narrow[..], wide[..m], "({k}, {m}) against ({k}, {})", m + 1);
    }
}

/// Verifies: REQ-ERASURE-17. Technique: decision-table, boundary. Oracle:
/// specification -- a shape is refused where k is nought, m is nought, or
/// k + m is more than 256; the rows of an MC/DC set, each condition's pair
/// differing in it alone and in the outcome, and k + m at 255, 256 and
/// 257, and counts beyond a byte.
#[test]
fn a_shape_without_data_without_parity_or_beyond_256_shards_is_refused() {
    let refused = |k: usize, m: usize| {
        Code::new(Codec::CauchyReedSolomon, k, m)
            == Err(Error::Shape {
                data_shards: k,
                parity_shards: m,
            })
    };
    // k = 0, m = 0, k + m > 256: the outcome by each condition alone.
    assert!(!refused(1, 1));
    assert!(refused(0, 1));
    assert!(refused(1, 0));
    assert!(refused(0, 0));
    assert!(!refused(200, 56));
    assert!(refused(200, 57));
    // k + m at 255, 256 and 257, from either side.
    for (k, m) in [(1, 254), (254, 1), (128, 127)] {
        assert!(!refused(k, m));
        assert!(!refused(k + 1, m));
        assert!(refused(k + 1, m + 1));
    }
    assert!(refused(255, 2));
    assert!(refused(2, 255));
    // A count no byte holds, alone and beside a valid one.
    assert!(refused(256, 1));
    assert!(refused(1, 256));
    assert!(refused(usize::MAX, usize::MAX));
    assert!(!refused(255, 1));
    assert!(!refused(1, 255));
}

/// Verifies: REQ-ERASURE-17. Technique: exhaustive, boundary. Oracle:
/// specification -- every count of data shards up to 300, with nought,
/// one, two and 300 parity shards, is built exactly where both counts are
/// at least one and sum to at most 256, and keeps its counts and codec;
/// and so is every shape whose sum is 255, 256 or 257, for the counts of
/// data shards at either end, up to 16 and from 240 (a wide shape of both
/// many data and many parity shards costs seconds to build unoptimised,
/// and the decision table holds its middle).
#[test]
fn every_shape_is_built_exactly_where_the_field_has_room_for_it() {
    let holds = |k: usize, m: usize| {
        let built = Code::new(Codec::CauchyReedSolomon, k, m);
        let room = k >= 1 && m >= 1 && k + m <= 256;
        assert_eq!(built.is_ok(), room, "({k}, {m})");
        if let Ok(code) = built {
            assert_eq!(
                (code.codec(), code.data_shards(), code.parity_shards()),
                (Codec::CauchyReedSolomon, k, m)
            );
        }
    };
    for k in 0..300 {
        for m in [0, 1, 2, 300] {
            holds(k, m);
        }
    }
    for k in (0..=16).chain(240..300) {
        for sum in [255, 256, 257] {
            holds(k, sum - k.min(sum));
        }
    }
}

/// Verifies: REQ-ERASURE-18. Technique: exhaustive. Oracle: specification
/// -- identifier 1 is the Cauchy Reed-Solomon codec and reads back to it;
/// every other byte is refused, naming it.
#[test]
fn every_identifier_but_the_codec_s_own_is_refused_and_named() {
    assert_eq!(Codec::CauchyReedSolomon.identifier(), 1);
    for identifier in 0..=u8::MAX {
        let read = Codec::try_from(identifier);
        if identifier == 1 {
            assert_eq!(read, Ok(Codec::CauchyReedSolomon));
        } else {
            assert_eq!(read, Err(Error::Codec { identifier }));
            assert_eq!(
                read.map_err(|error| error.to_string()),
                Err(format!(
                    "erasure codec {identifier} is not known to this build"
                ))
            );
        }
    }
}

/// Verifies: REQ-ERASURE-19. Technique: partition, boundary. Oracle:
/// specification -- shards of other counts, of lengths no multiple of a
/// block (one byte either side of one), and of lengths unlike the first
/// are refused before anything is written, the error naming the shard.
#[test]
fn an_encoding_of_shards_out_of_frame_is_refused_and_writes_nothing() {
    let code = code(3, 2);
    let data = vec![vec![1_u8; BLOCK]; 3];
    let attempt = |data: &[Vec<u8>], parity_lengths: &[usize]| {
        let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let mut parity: Vec<Vec<u8>> = parity_lengths
            .iter()
            .map(|&length| vec![0xee; length])
            .collect();
        let mut outputs: Vec<&mut [u8]> = parity.iter_mut().map(Vec::as_mut_slice).collect();
        let outcome = code.encode(&inputs, &mut outputs);
        assert!(
            parity.iter().flatten().all(|&byte| byte == 0xee),
            "written before a refusal"
        );
        outcome
    };
    let shards = |role, given, expected| {
        Err(Error::Shards {
            role,
            given,
            expected,
        })
    };
    assert_eq!(
        attempt(&data[..2], &[BLOCK, BLOCK]),
        shards(Role::Data, 2, 3)
    );
    assert_eq!(
        attempt(
            &[data.clone(), data[..1].to_vec()].concat(),
            &[BLOCK, BLOCK]
        ),
        shards(Role::Data, 4, 3)
    );
    assert_eq!(attempt(&data, &[BLOCK]), shards(Role::Parity, 1, 2));
    assert_eq!(attempt(&data, &[BLOCK; 3]), shards(Role::Parity, 3, 2));
    for length in [1, BLOCK - 1, BLOCK + 1, 2 * BLOCK - 1] {
        let short = vec![vec![1_u8; length]; 3];
        assert_eq!(
            attempt(&short, &[length; 2]),
            Err(Error::Alignment { length })
        );
    }
    let mut uneven = data.clone();
    uneven[2] = vec![1; 2 * BLOCK];
    assert_eq!(
        attempt(&uneven, &[BLOCK; 2]),
        Err(Error::Length {
            shard: 2,
            length: 2 * BLOCK,
            expected: BLOCK
        })
    );
    assert_eq!(
        attempt(&data, &[BLOCK, 0]),
        Err(Error::Length {
            shard: 4,
            length: 0,
            expected: BLOCK
        })
    );
    // Empty shards are framed: there is nothing to code.
    assert_eq!(attempt(&[vec![], vec![], vec![]], &[0, 0]), Ok(()));
}

/// Verifies: REQ-ERASURE-20. Technique: partition, boundary. Oracle:
/// specification -- a reconstruction is refused where the present shards
/// are not k, an index is beyond the code (n - 1 taken, n refused), or the
/// present shards are out of increasing order or named twice; each error
/// says what it refused.
#[test]
fn a_reconstruction_of_shards_the_code_cannot_name_is_refused() {
    let code = code(3, 2);
    assert_eq!(
        code.decoder(&[0, 1], &[2]).err(),
        Some(Error::Shards {
            role: Role::Present,
            given: 2,
            expected: 3
        })
    );
    assert_eq!(
        code.decoder(&[0, 1, 2, 3], &[4]).err(),
        Some(Error::Shards {
            role: Role::Present,
            given: 4,
            expected: 3
        })
    );
    assert!(code.decoder(&[0, 1, 4], &[2, 3]).is_ok());
    assert_eq!(
        code.decoder(&[0, 1, 5], &[2]).err(),
        Some(Error::Index {
            index: 5,
            shards: 5
        })
    );
    assert_eq!(
        code.decoder(&[0, 1, 2], &[5]).err(),
        Some(Error::Index {
            index: 5,
            shards: 5
        })
    );
    assert_eq!(
        code.decoder(&[0, 2, 1], &[3]).err(),
        Some(Error::Order { index: 1 })
    );
    assert_eq!(
        code.decoder(&[0, 2, 2], &[3]).err(),
        Some(Error::Order { index: 2 })
    );
    let error = code.decoder(&[1, 1, 3], &[0]).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "the present shards are to be named once each, in increasing order, and shard 1 follows one no smaller"
    );
    assert_eq!(
        code.decoder(&[0, 1, 9], &[2])
            .expect_err("refused")
            .to_string(),
        "shard 9 is beyond the code's 5 shards"
    );
}

/// Verifies: REQ-ERASURE-19. Technique: partition. Oracle: specification
/// -- a decoder handed other counts or lengths than it was made for
/// refuses before it writes, naming the wanted shard by its index.
#[test]
fn a_reconstruction_of_shards_out_of_frame_is_refused_and_writes_nothing() {
    let code = code(2, 2);
    let decoder = code.decoder(&[1, 3], &[0, 2]).expect("two present");
    let present = [vec![1_u8; BLOCK], vec![2_u8; BLOCK]];
    let attempt = |present: &[&[u8]], wanted_lengths: &[usize]| {
        let mut wanted: Vec<Vec<u8>> = wanted_lengths
            .iter()
            .map(|&length| vec![0xee; length])
            .collect();
        let mut outputs: Vec<&mut [u8]> = wanted.iter_mut().map(Vec::as_mut_slice).collect();
        let outcome = decoder.decode(present, &mut outputs);
        assert!(
            wanted.iter().flatten().all(|&byte| byte == 0xee),
            "written before a refusal"
        );
        outcome
    };
    assert_eq!(
        attempt(&[&present[0]], &[BLOCK, BLOCK]),
        Err(Error::Shards {
            role: Role::Present,
            given: 1,
            expected: 2
        })
    );
    assert_eq!(
        attempt(&[&present[0], &present[1]], &[BLOCK]),
        Err(Error::Shards {
            role: Role::Wanted,
            given: 1,
            expected: 2
        })
    );
    assert_eq!(
        attempt(&[&present[0], &present[1]], &[BLOCK, 2 * BLOCK]),
        Err(Error::Length {
            shard: 2,
            length: 2 * BLOCK,
            expected: BLOCK
        })
    );
    assert_eq!(
        attempt(&[&present[0], &present[1][..BLOCK - 64]], &[BLOCK, BLOCK]),
        Err(Error::Length {
            shard: 3,
            length: BLOCK - 64,
            expected: BLOCK
        })
    );
    assert_eq!(
        attempt(&[&present[0][..100], &present[1][..100]], &[100, 100]),
        Err(Error::Alignment { length: 100 })
    );
}

/// Verifies: REQ-ERASURE-17, REQ-ERASURE-19, REQ-ERASURE-20. Technique:
/// partition. Oracle: specification -- each refusal's sentence names what
/// it refused.
#[test]
fn every_refusal_says_what_it_refused() {
    let said = [
        (
            Error::Shape {
                data_shards: 0,
                parity_shards: 3,
            },
            "no erasure code has 0 data and 3 parity shards: each needs at least one, and at most 256 in all",
        ),
        (
            Error::Shards {
                role: Role::Data,
                given: 2,
                expected: 3,
            },
            "2 data shards were handed where the code takes 3",
        ),
        (
            Error::Shards {
                role: Role::Parity,
                given: 1,
                expected: 2,
            },
            "1 parity shards were handed where the code takes 2",
        ),
        (
            Error::Shards {
                role: Role::Present,
                given: 4,
                expected: 3,
            },
            "4 present shards were handed where the code takes 3",
        ),
        (
            Error::Shards {
                role: Role::Wanted,
                given: 0,
                expected: 1,
            },
            "0 wanted shards were handed where the code takes 1",
        ),
        (
            Error::Length {
                shard: 4,
                length: 0,
                expected: 512,
            },
            "shard 4 is 0 bytes long where the first one handed is 512",
        ),
        (
            Error::Alignment { length: 100 },
            "shards of 100 bytes are no multiple of the codec's block of 4096 bytes",
        ),
        (Error::Repeated { index: 3 }, "shard 3 is wanted twice"),
    ];
    for (error, sentence) in said {
        assert_eq!(error.to_string(), sentence);
        let source: &dyn std::error::Error = &error;
        assert!(source.source().is_none());
    }
}

/// Verifies: REQ-ERASURE-14, REQ-ERASURE-20. Technique: partition.
/// Oracle: relation -- a wanted shard that is present is its copy, beside
/// lost ones in any order; a shard wanted twice is refused, naming it.
#[test]
fn a_present_shard_wanted_is_its_copy_and_one_wanted_twice_is_refused() {
    let code = code(4, 2);
    let (data, parity) = encoded(&code, 3, 2 * BLOCK);
    let shards: Vec<Vec<u8>> = data.into_iter().chain(parity).collect();
    let made = decoded(&code, &shards, &[0, 2, 4, 5], &[2, 3, 1, 5]);
    let expected = [2, 3, 1, 5].map(|shard| shards[shard].clone());
    assert_eq!(made, expected);
    assert_eq!(
        code.decoder(&[0, 2, 4, 5], &[1, 3, 1]).err(),
        Some(Error::Repeated { index: 1 })
    );
}

/// The shapes a property draws: k from 1 to 12, m from 1 to 4, and the
/// widest the field allows beside them.
fn shapes() -> impl Strategy<Value = (usize, usize)> {
    prop_oneof![
        8 => (1_usize..=12, 1_usize..=4),
        1 => (1_usize..=255).prop_map(|k| (k, (256 - k).min(3))),
    ]
}

/// A shape of [`shapes`], and `k` of its shards in increasing order.
fn present_of_shapes() -> impl Strategy<Value = (usize, usize, Vec<usize>)> {
    shapes().prop_flat_map(|(k, m)| {
        (
            Just(k),
            Just(m),
            subsequence((0..k + m).collect::<Vec<usize>>(), k),
        )
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-ERASURE-12, REQ-ERASURE-16. Technique: property,
    /// differential. Oracle: reference -- the parity shards are the
    /// reference's, which multiplies symbol by symbol, for any data of
    /// any framed length.
    #[test]
    fn the_parity_of_any_data_is_the_reference_s(
        (k, m) in shapes(),
        blocks in 0_usize..=3,
        seed in any::<u64>(),
    ) {
        let code = code(k, m);
        let (data, parity) = encoded(&code, seed, blocks * BLOCK);
        prop_assert!(parity == common::encode(&data, m));
    }

    /// Verifies: REQ-ERASURE-14. Technique: property, differential. Oracle:
    /// reference -- from any k shards present, every lost shard is the
    /// encoded one and the reference decoder's, which eliminates over the
    /// symbols on its own.
    #[test]
    fn any_k_shards_give_back_the_lost_ones_as_the_reference_decoder_does(
        (k, m, present) in present_of_shapes(),
        blocks in 1_usize..=2,
        seed in any::<u64>(),
    ) {
        let code = code(k, m);
        let (data, parity) = encoded(&code, seed, blocks * BLOCK);
        let shards: Vec<Vec<u8>> = data.into_iter().chain(parity).collect();
        let all: Vec<usize> = (0..k + m).collect();
        let lost: Vec<usize> = all
            .iter()
            .copied()
            .filter(|shard| !present.contains(shard))
            .collect();
        let made = decoded(&code, &shards, &present, &lost);
        let held: Vec<(usize, Vec<u8>)> = present
            .iter()
            .map(|&shard| (shard, shards[shard].clone()))
            .collect();
        let reference = common::decode(k, m, &held, &lost);
        for (place, &shard) in lost.iter().enumerate() {
            prop_assert!(made[place] == shards[shard], "shard {} from {:?}", shard, present);
            prop_assert!(made[place] == reference[place]);
        }
    }
}

/// The lengths the framing tests hand a shard, the boundaries of its two
/// comparisons (a multiple of a block, the first's length): 0, 1,
/// BLOCK - 1, BLOCK, BLOCK + 1 and 2 BLOCK.
const LENGTHS: [usize; 6] = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK];

/// What the specification says of shards of `lengths`, each with its
/// index in the code, when their counts are right: the first's length a
/// multiple of a block, and the first shard unlike it named.
fn framing(lengths: &[(usize, usize)]) -> Result<(), Error> {
    let expected = lengths[0].1;
    if !expected.is_multiple_of(BLOCK) {
        return Err(Error::Alignment { length: expected });
    }
    match lengths.iter().find(|(_, length)| *length != expected) {
        Some(&(shard, length)) => Err(Error::Length {
            shard,
            length,
            expected,
        }),
        None => Ok(()),
    }
}

/// Every set of lengths the framing tests hand `shards` shards: the first
/// of each of [`LENGTHS`], and one other of each, the rest the first's.
fn length_sets(shards: usize) -> Vec<Vec<usize>> {
    let mut sets = Vec::new();
    for first in LENGTHS {
        for other in 1..shards.max(2) {
            for length in LENGTHS {
                let mut set = vec![first; shards];
                if other < shards {
                    set[other] = length;
                }
                sets.push(set);
            }
        }
    }
    sets
}

/// Verifies: REQ-ERASURE-19. Technique: exhaustive, boundary. Oracle:
/// specification -- for every shape of up to three data and two parity
/// shards, every count of data and parity shards from nought to one
/// beyond, and the boundary lengths of [`LENGTHS`] given to the first
/// shard and to any one other, the rest of the first's length, an
/// encoding refuses or accepts as the specification says: the data's
/// count, the parity's, the first length a multiple of a block, the first
/// shard unlike it. The lengths are enumerated at the boundaries of the
/// framing's two comparisons, not proved for every length: Kani's
/// harness for that waits on M0.140.
#[test]
fn every_framing_of_an_encoding_is_judged_as_the_specification_says() {
    for k in 1..=3 {
        for m in 1..=2 {
            let code = code(k, m);
            for data_count in 0..=k + 1 {
                for parity_count in 0..=m + 1 {
                    for lengths in length_sets(data_count + parity_count) {
                        let data: Vec<Vec<u8>> = lengths[..data_count]
                            .iter()
                            .map(|&length| vec![7; length])
                            .collect();
                        let mut parity: Vec<Vec<u8>> = lengths[data_count..]
                            .iter()
                            .map(|&length| vec![0; length])
                            .collect();
                        let inputs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
                        let mut outputs: Vec<&mut [u8]> =
                            parity.iter_mut().map(Vec::as_mut_slice).collect();
                        let expected = if data_count != k {
                            Err(Error::Shards {
                                role: Role::Data,
                                given: data_count,
                                expected: k,
                            })
                        } else if parity_count != m {
                            Err(Error::Shards {
                                role: Role::Parity,
                                given: parity_count,
                                expected: m,
                            })
                        } else {
                            framing(&lengths.iter().copied().enumerate().collect::<Vec<_>>())
                        };
                        assert_eq!(
                            code.encode(&inputs, &mut outputs),
                            expected,
                            "({k}, {m}) {lengths:?}"
                        );
                    }
                }
            }
        }
    }
}

/// Every list of `count` indices from nought to `most`, each at most
/// `most`.
fn index_lists(count: usize, most: usize) -> Vec<Vec<usize>> {
    (0..count).fold(vec![Vec::new()], |lists, _| {
        lists
            .iter()
            .flat_map(|list| {
                (0..=most).map(move |index| {
                    let mut longer = list.clone();
                    longer.push(index);
                    longer
                })
            })
            .collect()
    })
}

/// Verifies: REQ-ERASURE-14, REQ-ERASURE-20. Technique: exhaustive.
/// Oracle: specification, relation -- for every shape of up to three data
/// and two parity shards, every list of present shards of up to k + 1
/// indices and every list of wanted ones of up to two, each index up to
/// one beyond the code, a reconstruction is refused as the specification
/// says -- the present count, an index beyond the code in the present
/// then the wanted order, the present out of increasing order, a shard
/// wanted twice -- and, where it is made, gives back every wanted shard.
#[test]
fn every_naming_of_a_reconstruction_is_judged_as_the_specification_says() {
    for k in 1..=3 {
        for m in 1..=2 {
            let n = k + m;
            let code = code(k, m);
            let (data, parity) = encoded(&code, 17, BLOCK);
            let shards: Vec<Vec<u8>> = data.into_iter().chain(parity).collect();
            for present_count in 0..=k + 1 {
                for present in index_lists(present_count, n) {
                    for wanted_count in 0..=2 {
                        for wanted in index_lists(wanted_count, n) {
                            let beyond = present.iter().chain(&wanted).find(|&&index| index >= n);
                            let unordered = present.windows(2).find(|pair| pair[0] >= pair[1]);
                            let repeated = if wanted_count == 2 && wanted[0] == wanted[1] {
                                Some(wanted[1])
                            } else {
                                None
                            };
                            let expected = if present_count != k {
                                Some(Error::Shards {
                                    role: Role::Present,
                                    given: present_count,
                                    expected: k,
                                })
                            } else if let Some(&index) = beyond {
                                Some(Error::Index { index, shards: n })
                            } else if let Some(pair) = unordered {
                                Some(Error::Order { index: pair[1] })
                            } else {
                                repeated.map(|index| Error::Repeated { index })
                            };
                            let decoder = code.decoder(&present, &wanted);
                            assert_eq!(
                                decoder.as_ref().err().copied(),
                                expected,
                                "({k}, {m}) {present:?} {wanted:?}"
                            );
                            if let Ok(decoder) = decoder {
                                let inputs: Vec<&[u8]> = present
                                    .iter()
                                    .map(|&shard| shards[shard].as_slice())
                                    .collect();
                                let mut made = vec![vec![0_u8; BLOCK]; wanted_count];
                                let mut outputs: Vec<&mut [u8]> =
                                    made.iter_mut().map(Vec::as_mut_slice).collect();
                                decoder
                                    .decode(&inputs, &mut outputs)
                                    .expect("framed shards");
                                let expected_shards: Vec<Vec<u8>> =
                                    wanted.iter().map(|&shard| shards[shard].clone()).collect();
                                assert_eq!(
                                    made, expected_shards,
                                    "({k}, {m}) {present:?} {wanted:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Verifies: REQ-ERASURE-19. Technique: exhaustive, boundary. Oracle:
/// specification -- a decoder of every shape of up to three data and two
/// parity shards, for two lost shards or one, handed every count of
/// present and wanted shards from nought to one beyond and the boundary
/// lengths of [`LENGTHS`] given to the first shard and to any one other,
/// the rest of the first's length, refuses or accepts them as the
/// specification says, the shards named by their indices in the code.
/// Enumerated, not proved for every length: Kani's harness for that
/// waits on M0.140.
#[test]
fn every_framing_of_a_reconstruction_is_judged_as_the_specification_says() {
    for k in 1..=3 {
        for m in 1..=2 {
            let code = code(k, m);
            let present: Vec<usize> = (m..k + m).collect();
            let wanted: Vec<usize> = (0..m).collect();
            let decoder = code.decoder(&present, &wanted).expect("k present in order");
            for present_count in 0..=k + 1 {
                for wanted_count in 0..=m + 1 {
                    for lengths in length_sets(present_count + wanted_count) {
                        let inputs: Vec<Vec<u8>> = lengths[..present_count]
                            .iter()
                            .map(|&length| vec![3; length])
                            .collect();
                        let mut outputs: Vec<Vec<u8>> = lengths[present_count..]
                            .iter()
                            .map(|&length| vec![0; length])
                            .collect();
                        let inputs: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
                        let mut outputs: Vec<&mut [u8]> =
                            outputs.iter_mut().map(Vec::as_mut_slice).collect();
                        let expected = if present_count != k {
                            Err(Error::Shards {
                                role: Role::Present,
                                given: present_count,
                                expected: k,
                            })
                        } else if wanted_count != m {
                            Err(Error::Shards {
                                role: Role::Wanted,
                                given: wanted_count,
                                expected: m,
                            })
                        } else {
                            let indices = present.iter().chain(&wanted).copied();
                            framing(&indices.zip(lengths.iter().copied()).collect::<Vec<_>>())
                        };
                        assert_eq!(
                            decoder.decode(&inputs, &mut outputs),
                            expected,
                            "({k}, {m}) {lengths:?}"
                        );
                    }
                }
            }
        }
    }
}
