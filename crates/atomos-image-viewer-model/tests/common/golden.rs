// SPDX-License-Identifier: GPL-3.0-or-later

//! Golden pictures: a render, as the PNG file [`png::written`] makes of
//! it, held to `tests/golden/<id>/<name>.png` within [`TOLERANCE`] a
//! channel, and written there only with `ATOMOS_BLESS=1` (§5d rule 32).

use std::path::PathBuf;

use atomos_image_viewer_model::picture::Picture;
use atomos_testkit::golden::Judged;

use super::png;

/// The most a channel may differ from its golden: one step, the
/// rounding a different C library's power function may move.
pub(crate) const TOLERANCE: u8 = 1;

/// The path of golden `name` of `id`.
pub(crate) fn path(id: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(id)
        .join(format!("{name}.png"))
}

/// How the golden file `kept` holds `picture` where its bytes are not the
/// PNG file of `picture`: alike where it is a picture of the same size
/// whose every channel is at most [`TOLERANCE`] off; otherwise what
/// differs.
pub(crate) fn judged(picture: &Picture, kept: &[u8]) -> Judged {
    let Some(golden) = png::readable(kept) else {
        return Judged::Differs(
            "the golden is not a PNG file as the tests' writer writes one".to_owned(),
        );
    };
    if (golden.width(), golden.height()) != (picture.width(), picture.height()) {
        return Judged::Differs(format!(
            "the golden is {}x{} pixels, the picture {}x{}",
            golden.width(),
            golden.height(),
            picture.width(),
            picture.height()
        ));
    }
    let worst = golden
        .pixels()
        .iter()
        .zip(picture.pixels())
        .map(|(expected, got)| expected.abs_diff(*got))
        .max()
        .unwrap_or(0);
    if worst <= TOLERANCE {
        Judged::Alike(format!(
            "a channel is at most {worst} off its golden, within {TOLERANCE}"
        ))
    } else {
        Judged::Differs(format!(
            "a channel is {worst} off its golden, more than {TOLERANCE}"
        ))
    }
}
