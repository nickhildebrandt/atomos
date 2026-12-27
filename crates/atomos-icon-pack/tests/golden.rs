// SPDX-License-Identifier: GPL-3.0-or-later AND LGPL-3.0-only

//! A full-colour icon's picture is written as it was before the one
//! encoder deflated it: `tests/fixtures/golden/folder-32.pack` holds a pack
//! of one picture deflated by zlib's raw stream at its best level, and the
//! writer writes those bytes again (decision 0393).

use std::collections::BTreeMap;

use atomos_icon_pack::{Icon, IconPack, Picture, write};

/// The pack as it was written.
const GOLDEN: &[u8] = include_bytes!("fixtures/golden/folder-32.pack");

/// A picture of 32 by 32 pixels whose channels repeat at several
/// distances, so that each level of DEFLATE matches it otherwise.
fn picture() -> Picture {
    let mut pixels = Vec::with_capacity(32 * 32 * 4);
    for y in 0..32_u32 {
        for x in 0..32_u32 {
            for channel in [
                ((x * 7 + y * 3) % 13) * 19,
                (x ^ y) * 5,
                ((x * y) % 17) * 15,
                255,
            ] {
                pixels.push(u8::try_from(channel & 0xff).expect("a byte"));
            }
        }
    }
    Picture {
        width: 32,
        height: 32,
        pixels,
    }
}

// Technique: golden file. Oracle: the bytes the writer wrote through
// zlib's own binding at the same level.
#[test]
fn a_picture_is_deflated_to_the_bytes_it_was_at_the_same_level() {
    let pack = IconPack {
        icons: BTreeMap::from([("folder".to_owned(), Icon::Colour(vec![picture()]))]),
    };
    assert_eq!(write(&pack).expect("written"), GOLDEN);
    let read = atomos_icon_pack::read(GOLDEN).expect("read");
    assert_eq!(read.owned().expect("its icons"), pack);
}
