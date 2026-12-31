// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz target `read_font_index`, each written by the
//! crate's own writer and held to what it writes now; `ATOMOS_BLESS=1
//! cargo test -p atomos-font-index --test seeds` writes them again. Each is
//! an index, so that a run starts deep in the reader: none at all, the
//! desktop's order over a Latin and a CJK collection's faces with a
//! variable face, and a face whose coverage takes three groups.

use std::path::Path;

use atomos_font_index::{Axis, Chain, Coverage, Face, Generic, Index, Script, Slant, read, write};

/// A face of `family` in `path`'s `index`th place, covering `ranges`.
fn face(path: &str, index: u32, family: &str, ranges: Vec<(u32, u32)>) -> Face {
    Face {
        path: path.to_owned(),
        index,
        family: family.to_owned(),
        style: "Regular".to_owned(),
        names: vec![format!("{}-Regular", family.replace(' ', ""))],
        weight: 400,
        width: 100,
        slant: Slant::Upright,
        fixed_pitch: false,
        panose: [2, 11, 6, 3, 3, 8, 4, 2, 2, 4],
        family_class: 0x0805,
        code_pages: 0x6000_009f_dfd7_0000,
        axes: Vec::new(),
        coverage: Coverage::new(ranges).expect("a coverage"),
    }
}

/// The desktop's order over three faces: a Latin face, a variable one and
/// two of a CJK collection.
fn desktop() -> Index {
    let mut variable = face(
        "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf",
        0,
        "DejaVu Serif",
        vec![(0x20, 0x7e), (0xa0, 0x17f)],
    );
    variable.axes = vec![Axis {
        tag: *b"wght",
        least: 100 << 16,
        default: 400 << 16,
        greatest: 900 << 16,
    }];
    variable.slant = Slant::Italic;
    let han = vec![(0x3000, 0x303f), (0x4e00, 0x9fff)];
    let chains = atomos_font_index::order::chains(&[
        "Cantarell",
        "DejaVu Serif",
        "Noto Sans CJK JP",
        "Noto Sans CJK KR",
    ]);
    let mut chains: Vec<Chain> = chains;
    chains.push(Chain {
        generic: Generic::SansSerif,
        script: Script::new(*b"Hani").expect("a script"),
        language: "ja".to_owned(),
        families: vec!["Noto Sans CJK JP".to_owned()],
    });
    Index::new(
        vec![
            face(
                "/usr/share/fonts/opentype/cantarell/Cantarell-VF.otf",
                0,
                "Cantarell",
                vec![(0x20, 0x7e), (0xa0, 0x24f)],
            ),
            variable,
            face(
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                0,
                "Noto Sans CJK JP",
                han.clone(),
            ),
            face(
                "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
                1,
                "Noto Sans CJK KR",
                han,
            ),
        ],
        chains,
    )
    .expect("an index")
}

/// Verifies: REQ-FONTINDEX-3. Technique: scenario. Oracle: specification
/// (the writer's own bytes, kept as the corpus, each read back).
#[test]
fn the_seeds_are_what_the_writer_writes() {
    let groups = face(
        "/usr/share/fonts/many.ttf",
        0,
        "Many",
        (0..70).map(|n| (n * 4, n * 4 + 1)).collect(),
    );
    let seeds = [
        ("empty", write(&Index::default())),
        ("desktop", write(&desktop())),
        (
            "three-groups",
            write(&Index::new(vec![groups], Vec::new()).expect("an index")),
        ),
    ];
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/read_font_index");
    for (file, seed) in &seeds {
        assert!(read(seed).is_ok(), "{file}");
        atomos_testkit::golden::held(directory.join(file), seed);
    }
}
