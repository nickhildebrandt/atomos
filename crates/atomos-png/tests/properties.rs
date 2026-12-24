// SPDX-License-Identifier: Apache-2.0

//! What holds for every PNG framing, not just the chosen ones: chunks
//! framed and read back are the same chunks, at the places they were
//! written; and a framing with any byte changed or cut is still read as
//! exactly its bytes, or refused -- never misread, never a panic.

use atomos_png::{Chunk, Error, SIGNATURE, framed, read};
use proptest::prelude::*;

/// A chunk type of four letters, never `IEND`.
fn kind() -> impl Strategy<Value = [u8; 4]> {
    proptest::array::uniform4(prop_oneof![b'a'..=b'z', b'A'..=b'Z'])
        .prop_filter("not the end", |kind| kind != b"IEND")
}

/// A PNG framing of `chunks`, its end, and `after`; and where each of
/// `chunks` begins.
fn written(chunks: &[([u8; 4], Vec<u8>)], after: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut png = SIGNATURE.to_vec();
    let mut places = Vec::new();
    for (kind, data) in chunks {
        places.push(png.len());
        png.extend(framed(*kind, data).expect("a chunk"));
    }
    png.extend(framed(*b"IEND", &[]).expect("the end"));
    png.extend_from_slice(after);
    (png, places)
}

/// The bytes `png`'s walk read, if it read to the end: the signature,
/// every chunk as framed, and what follows the end.
fn reread(png: &[u8]) -> Result<Vec<u8>, Error> {
    let mut chunks = read(png)?;
    let read: Vec<Chunk<'_>> = chunks.by_ref().collect::<Result<_, _>>()?;
    let mut again = SIGNATURE.to_vec();
    for chunk in &read {
        assert_eq!(
            framed(chunk.kind, chunk.data).as_deref(),
            Some(chunk.framed)
        );
        again.extend_from_slice(chunk.framed);
    }
    again.extend_from_slice(chunks.after_end().expect("the walk reached the end"));
    Ok(again)
}

/// Some chunks, never the end.
fn chunks() -> impl Strategy<Value = Vec<([u8; 4], Vec<u8>)>> {
    proptest::collection::vec(
        (kind(), proptest::collection::vec(any::<u8>(), 0..64)),
        0..8,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn framed_chunks_are_read_back_as_written(
        chunks in chunks(),
        after in proptest::collection::vec(any::<u8>(), 0..16),
    ) {
        let (png, places) = written(&chunks, &after);
        let mut walk = read(&png).expect("a PNG");
        let read: Vec<Chunk<'_>> = walk.by_ref().collect::<Result<_, _>>().expect("chunks");
        prop_assert_eq!(read.len(), chunks.len() + 1);
        for ((chunk, (kind, data)), at) in read.iter().zip(&chunks).zip(places) {
            prop_assert_eq!(chunk.kind, *kind);
            prop_assert_eq!(chunk.data, &data[..]);
            prop_assert_eq!(chunk.at, at);
        }
        prop_assert_eq!(walk.after_end(), Some(&after[..]));
        prop_assert_eq!(reread(&png), Ok(png));
    }

    #[test]
    fn a_changed_or_cut_framing_is_read_as_its_bytes_or_refused(
        chunks in chunks(),
        place in any::<prop::sample::Index>(),
        flip in 1_u8..=255,
        cut in any::<bool>(),
    ) {
        let (mut png, _) = written(&chunks, &[]);
        let at = place.index(png.len());
        if cut {
            png.truncate(at);
        } else {
            png[at] ^= flip;
        }
        if let Ok(again) = reread(&png) {
            prop_assert_eq!(again, png);
        }
    }
}
