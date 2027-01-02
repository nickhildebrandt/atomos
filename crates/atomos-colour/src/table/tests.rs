// SPDX-License-Identifier: Apache-2.0

//! The walk of a profile's tag table, held to each bound at its edge --
//! the tags' count, a signature named twice, data outside the profile, the
//! values summed -- and to the values each type of tag declares, counted
//! as ISO 15076-1 lays the type out.

use super::{MOST_TAGS, Table, Tag, VALUES_PER_BYTE, built, curve, held, table, text};

/// A profile of a zeroed header, the table of `entries` -- each a
/// signature, an offset and a size -- and `data` after it, padded with
/// noughts to `length` bytes where that is longer.
fn profile(entries: &[([u8; 4], u32, u32)], data: &[u8], length: usize) -> Vec<u8> {
    let mut bytes = vec![0; 128];
    bytes.extend(u32::try_from(entries.len()).expect("a count").to_be_bytes());
    for (signature, offset, size) in entries {
        bytes.extend(signature);
        bytes.extend(offset.to_be_bytes());
        bytes.extend(size.to_be_bytes());
    }
    bytes.extend(data);
    if bytes.len() < length {
        bytes.resize(length, 0);
    }
    bytes
}

/// Where the table's entry `index` begins.
fn entry_at(index: usize) -> usize {
    132 + 12 * index
}

/// A `curv` of `entries` entries, each nought.
fn curv(entries: u32) -> Vec<u8> {
    let mut data = b"curv\0\0\0\0".to_vec();
    data.extend(entries.to_be_bytes());
    data.resize(12 + 2 * entries as usize, 0);
    data
}

/// A `para` of the function type `function`, its parameters nought.
fn para(function: u16) -> Vec<u8> {
    let mut data = b"para\0\0\0\0".to_vec();
    data.extend(function.to_be_bytes());
    data.extend([0, 0]);
    data.resize(12 + 4 * [1, 3, 4, 5, 7][usize::from(function)], 0);
    data
}

/// The header of an `mft1` or `mft2` of `inputs` and `outputs` channels
/// and a grid of `grid` points a side, its matrix nought.
fn lut_header(kind: [u8; 4], inputs: u8, outputs: u8, grid: u8) -> Vec<u8> {
    let mut data = kind.to_vec();
    data.extend([0; 4]);
    data.extend([inputs, outputs, grid, 0]);
    data.resize(48, 0);
    data
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: specification
/// (lcms2's `MAX_TABLE_TAG`): a table of the most tags is walked, one more
/// is refused at the count before an entry is read.
#[test]
fn a_table_of_the_most_tags_is_walked_and_one_more_is_refused_at_its_count() {
    let signature = |index: u32| (index + 0x6100_0000).to_be_bytes();
    let at_most: Vec<_> = (0..MOST_TAGS)
        .map(|index| (signature(index), 0, 0))
        .collect();
    assert_eq!(held(&profile(&at_most, &[], 0)), Ok(()));
    let past: Vec<_> = (0..=MOST_TAGS)
        .map(|index| (signature(index), 0, 0))
        .collect();
    let refused = held(&profile(&past, &[], 0));
    assert_eq!(refused, Err(Table::Count));
    assert_eq!(
        refused.map_err(|table| table.to_string()),
        Err(
            "the ICC profile's tag table, counted at byte 128, names more than the 100 tags a \
             profile may"
                .to_owned()
        )
    );
    // The count alone refuses: no entry of the 441,670 it names is there.
    let mut named = vec![0; 128];
    named.extend(441_670_u32.to_be_bytes());
    assert_eq!(held(&named), Err(Table::Count));
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification:
/// bytes that end before their count is whole are the engine's to refuse,
/// and a table cut short is refused at the entry it cuts.
#[test]
fn a_table_cut_short_is_refused_at_the_entry_it_cuts_and_a_count_cut_short_is_the_engine_s() {
    assert_eq!(held(&[0; 131]), Ok(()));
    assert_eq!(held(&[]), Ok(()));
    let mut bytes = profile(&[(*b"rXYZ", 0, 0), (*b"gXYZ", 0, 0)], &[], 0);
    bytes.truncate(entry_at(1) + 11);
    let refused = held(&bytes);
    assert_eq!(refused, Err(Table::Cut { at: entry_at(1) }));
    assert_eq!(
        refused.map_err(|table| table.to_string()),
        Err("the ICC profile's tag table is cut short at byte 144".to_owned())
    );
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (a tag table names each tag once, ISO 15076-1 7.3): the second entry
/// of a signature is refused at its offset, naming the tag's kind; an
/// unknown signature named twice is refused as unknown.
#[test]
fn a_signature_named_twice_is_refused_at_its_second_entry() {
    let data = curv(0);
    let twice = profile(
        &[
            (*b"A2B0", 168, 12),
            (*b"rTRC", 168, 12),
            (*b"A2B0", 168, 12),
        ],
        &data,
        0,
    );
    let refused = held(&twice);
    assert_eq!(
        refused,
        Err(Table::Repeated {
            at: entry_at(2),
            tag: Tag::DeviceToPcsPerceptual
        })
    );
    assert_eq!(
        refused.map_err(|table| table.to_string()),
        Err("the ICC profile's tag table names the tag `A2B0` again at byte 156".to_owned())
    );
    let unknown = profile(&[(*b"zzzz", 0, 0), (*b"zzzz", 0, 0)], &[], 0);
    let refused = held(&unknown);
    assert_eq!(
        refused,
        Err(Table::Repeated {
            at: entry_at(1),
            tag: Tag::Unknown
        })
    );
    assert_eq!(
        refused.map_err(|table| table.to_string()),
        Err(
            "the ICC profile's tag table names the tag of an unknown signature again at byte 144"
                .to_owned()
        )
    );
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: specification:
/// data ending at the profile's last byte is inside it; a byte past, an
/// offset past the end, and an offset and size whose sum passes the
/// numbers' range are outside, refused at their entry.
#[test]
fn a_tag_s_data_past_the_profile_s_end_is_refused_at_its_entry() {
    let length = 200;
    let inside = profile(&[(*b"wtpt", 180, 20)], &[], length);
    assert_eq!(held(&inside), Ok(()));
    for (offset, size) in [(180, 21), (201, 0), (u32::MAX, 1), (1, u32::MAX)] {
        let outside = profile(&[(*b"cprt", 0, 0), (*b"wtpt", offset, size)], &[], length);
        let refused = held(&outside);
        assert_eq!(
            refused,
            Err(Table::Outside {
                at: entry_at(1),
                tag: Tag::WhitePoint
            }),
            "{offset} and {size}"
        );
        assert_eq!(
            refused.map_err(|table| table.to_string()),
            Err(
                "the ICC profile's tag `wtpt`, named at byte 144, lies outside the profile"
                    .to_owned()
            )
        );
    }
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: specification:
/// values summed to exactly the bound pass; one value more is refused at
/// the entry that passed it, naming it.
#[test]
fn the_values_summed_to_the_bound_pass_and_one_more_is_refused_at_the_entry_past_it() {
    // A `curv` declaring its entries, at 156, in a profile of `length`.
    let declaring = |entries: u32, length: usize| {
        let mut data = b"curv\0\0\0\0".to_vec();
        data.extend(entries.to_be_bytes());
        profile(&[(*b"kTRC", 144, 12)], &data, length)
    };
    let length = 1000;
    let most = u32::try_from(VALUES_PER_BYTE).expect("a small bound") * 1000;
    assert_eq!(held(&declaring(most, length)), Ok(()));
    let refused = held(&declaring(most + 1, length));
    assert_eq!(
        refused,
        Err(Table::Values {
            at: entry_at(0),
            tag: Tag::GreyCurve
        })
    );
    assert_eq!(
        refused.map_err(|table| table.to_string()),
        Err(
            "the ICC profile's tags, to the tag `kTRC` named at byte 132, declare more values \
             than the 4 a byte of the profile may"
                .to_owned()
        )
    );
    // Shared data counts for each entry that names it, as the engine reads
    // it for each: three curves of a third of the bound each pass, and a
    // fourth entry sharing them is past it.
    let third = most / 3;
    let mut data = b"curv\0\0\0\0".to_vec();
    data.extend(third.to_be_bytes());
    let shared = |signatures: &[[u8; 4]]| {
        let data_at = u32::try_from(entry_at(signatures.len())).expect("a small table");
        let entries: Vec<_> = signatures
            .iter()
            .map(|signature| (*signature, data_at, 12))
            .collect();
        profile(&entries, &data, length)
    };
    assert_eq!(held(&shared(&[*b"rTRC", *b"gTRC", *b"bTRC"])), Ok(()));
    assert_eq!(
        held(&shared(&[*b"rTRC", *b"gTRC", *b"bTRC", *b"kTRC"])),
        Err(Table::Values {
            at: entry_at(3),
            tag: Tag::GreyCurve
        })
    );
}

/// Verifies: REQ-COLOUR-12. Technique: boundary. Oracle: the engine's
/// reading (moxcms's `read_trc_tag_s`): an entry of no size names its
/// data to the profile's end, as the engine reads a curve of no size, and
/// is counted so; one past the end is outside.
#[test]
fn an_entry_of_no_size_is_counted_to_the_profile_s_end() {
    let most = u32::try_from(VALUES_PER_BYTE).expect("a small bound") * 1000;
    let mut data = b"curv\0\0\0\0".to_vec();
    data.extend(most.to_be_bytes());
    let named = |count: usize| {
        let data_at = u32::try_from(entry_at(count)).expect("a small table");
        let entries: Vec<_> = [*b"rTRC", *b"gTRC"][..count]
            .iter()
            .map(|signature| (*signature, data_at, 0))
            .collect();
        profile(&entries, &data, 1000)
    };
    assert_eq!(held(&named(1)), Ok(()));
    assert_eq!(
        held(&named(2)),
        Err(Table::Values {
            at: entry_at(1),
            tag: Tag::GreenCurve
        })
    );
    assert_eq!(
        held(&profile(&[(*b"rTRC", 1001, 0)], &[], 1000)),
        Err(Table::Outside {
            at: entry_at(0),
            tag: Tag::RedCurve
        })
    );
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (ISO 15076-1, 10.6 and 10.18): a `curv`'s entries, a `para`'s
/// parameters by its function type, nothing for another type or a type cut
/// short; each with the bytes it takes.
#[test]
fn a_curve_counts_its_entries_or_its_parameters() {
    assert_eq!(curve(&curv(0), 0), (0, 12));
    assert_eq!(curve(&curv(1024), 0), (1024, 12 + 2048));
    for (function, parameters) in [(0, 1), (1, 3), (2, 4), (3, 5), (4, 7)] {
        assert_eq!(
            curve(&para(function), 0),
            (
                parameters,
                12 + 4 * usize::try_from(parameters).expect("a few")
            ),
            "{function}"
        );
    }
    let mut unknown = para(0);
    unknown[8..10].copy_from_slice(&5_u16.to_be_bytes());
    assert_eq!(curve(&unknown, 0), (0, 12));
    assert_eq!(curve(b"sf32\0\0\0\0", 0), (0, 12));
    assert_eq!(curve(b"cur", 0), (0, 12));
    assert_eq!(curve(b"curv", 0), (0, 12));
    // At an offset, as an `mAB `'s curves lie one after another.
    let mut two = curv(3);
    two.resize(20, 0);
    two.extend(para(2));
    assert_eq!(curve(&two, 20), (4, 28));
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (ISO 15076-1, 10.10 and 10.11): an `mft1`'s 256 entries a channel of its
/// input and output tables and its grid's points; an `mft2`'s entries as
/// it declares them; nothing for a table shorter than its header, or an
/// `mft2` without its counts.
#[test]
fn an_mft_table_counts_its_tables_and_its_grid() {
    let mft1 = lut_header(*b"mft1", 3, 4, 17);
    assert_eq!(table(&mft1), 256 * 3 + 17_u64.pow(3) * 4 + 256 * 4);
    let mut mft2 = lut_header(*b"mft2", 4, 3, 9);
    mft2.extend(4096_u16.to_be_bytes());
    mft2.extend(2_u16.to_be_bytes());
    assert_eq!(table(&mft2), 4096 * 4 + 9_u64.pow(4) * 3 + 2 * 3);
    assert_eq!(table(&lut_header(*b"mft2", 3, 3, 2)), 0);
    assert_eq!(table(&mft1[..47]), 0);
    assert_eq!(table(&lut_header(*b"sf32", 3, 3, 2)), 0);
    // A grid no number holds counts as the most: the sum refuses it.
    assert_eq!(table(&lut_header(*b"mft1", 255, 3, 255)), u64::MAX);
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (ISO 15076-1, 10.12 and 10.13): an `mAB `'s B and M curves are its
/// outputs', its A curves its inputs', its grid the points of its inputs'
/// sides times its outputs, its matrix twelve numbers; an `mBA ` the other
/// way round; a part at offset nought is absent; a table of more than four
/// channels on both sides the engine passes over.
#[test]
fn an_m_table_counts_its_curves_its_matrix_and_its_grid() {
    // Three channels in, one out: B and M one curve each, A three, a grid
    // of 2 by 3 by 4 points, one value each.
    let layout = |kind: &[u8; 4], inputs: u8, outputs: u8| {
        let mut data = kind.to_vec();
        data.extend([0; 4]);
        data.extend([inputs, outputs, 0, 0]);
        // B, matrix, M, grid, A.
        for offset in [48_u32, 200, 100, 300, 160] {
            data.extend(offset.to_be_bytes());
        }
        data.resize(48, 0);
        data.extend(curv(10));
        data.resize(100, 0);
        data.extend(curv(20));
        data.resize(160, 0);
        for entries in [1, 2, 3] {
            data.extend(curv(entries));
            data.resize(data.len().next_multiple_of(4), 0);
        }
        data.resize(300, 0);
        data.extend([2, 3, 4]);
        data.resize(320, 0);
        data
    };
    let mab = layout(b"mAB ", 3, 1);
    assert_eq!(table(&mab), 10 + 20 + (1 + 2 + 3) + 12 + 2 * 3 * 4);
    // As an `mBA `, the same offsets hold B and M curves of the three
    // inputs, the first of each the only curve there, and A curves of the
    // one output.
    let mba = layout(b"mBA ", 3, 1);
    assert_eq!(table(&mba), 10 + 20 + 1 + 12 + 2 * 3 * 4);
    let mut absent = layout(b"mAB ", 3, 1);
    absent[12..32].fill(0);
    assert_eq!(table(&absent), 0);
    assert_eq!(table(&layout(b"mAB ", 5, 5)), 0);
    assert!(table(&layout(b"mAB ", 5, 4)) > 0);
    // A table naming more than sixteen channels in: the grid's sixteen
    // sides are the engine's, the precision and padding after them none.
    let mut wide = b"mAB \0\0\0\0".to_vec();
    wide.extend([20, 3, 0, 0]);
    for offset in [0_u32, 0, 0, 32, 0] {
        wide.extend(offset.to_be_bytes());
    }
    wide.extend([2; 16]);
    wide.extend([1, 0, 0, 0]);
    wide.resize(wide.len() + (3 << 16), 0);
    assert_eq!(table(&wide), 3 << 16);
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (ISO 15076-1, 10.15 and 10.24; ICC.1:2001-04, 6.5.17): a `text`'s
/// characters, a `desc`'s ASCII and Unicode characters, an `mluc`'s
/// records and each record's UTF-16 units, nothing for records not in the
/// tag or of another size than a record's, or another type.
#[test]
fn a_text_counts_its_characters_and_its_records() {
    assert_eq!(text(b"text\0\0\0\0hello"), 5);
    let mut desc = b"desc\0\0\0\0".to_vec();
    desc.extend(5_u32.to_be_bytes());
    desc.extend(b"hello");
    assert_eq!(text(&desc), 5);
    desc.extend([0; 4]);
    desc.extend(7_u32.to_be_bytes());
    assert_eq!(text(&desc), 5 + 7);
    let mluc = |records: u32, size: u32, length: u32| {
        let mut data = b"mluc\0\0\0\0".to_vec();
        data.extend(records.to_be_bytes());
        data.extend(size.to_be_bytes());
        for _ in 0..records {
            data.extend(b"enUS");
            data.extend(length.to_be_bytes());
            data.extend(16_u32.to_be_bytes());
        }
        data
    };
    // Three records of the same ten units: each is decoded, so each counts.
    assert_eq!(text(&mluc(3, 12, 20)), 3 + 3 * 10);
    assert_eq!(text(&mluc(3, 11, 20)), 0);
    let mut cut = mluc(3, 12, 20);
    cut.truncate(cut.len() - 1);
    assert_eq!(text(&cut), 0);
    let mut countless = mluc(1, 12, 20);
    countless[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(text(&countless), 0);
    assert_eq!(text(b"mluc"), 0);
    assert_eq!(text(b"XYZ \0\0\0\0"), 0);
    assert_eq!(text(b"te"), 0);
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification:
/// each kind of tag is counted by how the engine reads it -- a fixed shape
/// as nine values, a passed-over tag and an unknown one as none.
#[test]
fn each_kind_of_tag_is_counted_as_the_engine_reads_it() {
    assert_eq!(built(Tag::of(*b"wtpt").reading(), b""), 9);
    assert_eq!(built(Tag::of(*b"chrm").reading(), &curv(5)), 0);
    assert_eq!(built(Tag::of(*b"zzzz").reading(), &curv(5)), 0);
    assert_eq!(built(Tag::of(*b"gTRC").reading(), &curv(5)), 5);
    assert_eq!(
        built(Tag::of(*b"gamt").reading(), &lut_header(*b"mft1", 1, 1, 2)),
        256 + 2 + 256
    );
    assert_eq!(built(Tag::of(*b"cprt").reading(), b"text\0\0\0\0ab"), 2);
}

/// Verifies: REQ-COLOUR-12. Technique: partition. Oracle: specification
/// (ISO 15076-1, clause 9): every signature the engine reads is a tag of
/// its own, said by its four letters; any other is unknown.
#[test]
fn a_signature_is_its_tag_and_its_tag_says_its_signature() {
    let mut tags = Vec::new();
    for (tag, signature, _) in super::KNOWN {
        assert_eq!(Tag::of(signature), tag);
        assert_eq!(tag.word().as_bytes(), signature);
        assert_eq!(tag.to_string(), format!("`{}`", tag.word()));
        assert!(!tags.contains(&tag), "{tag:?} twice");
        tags.push(tag);
    }
    assert_eq!(Tag::of(*b"ZZZZ"), Tag::Unknown);
    assert_eq!(Tag::Unknown.word(), "unknown");
    assert_eq!(Tag::Unknown.to_string(), "of an unknown signature");
}
