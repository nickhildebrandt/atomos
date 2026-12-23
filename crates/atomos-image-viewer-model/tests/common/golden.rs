// SPDX-License-Identifier: GPL-3.0-or-later

//! Golden pictures: a render held to `tests/golden/<id>/<name>.png`,
//! written there only with `ATOMOS_BLESS=1` (§5d rule 32).

use std::path::PathBuf;

use atomos_image_viewer_model::picture::Picture;

use super::png;

/// The most a channel may differ from its golden: one step, the
/// rounding a different C library's power function may move.
pub(crate) const TOLERANCE: u8 = 1;

/// The path of golden `name` of `id`.
fn path(id: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(id)
        .join(format!("{name}.png"))
}

/// `picture` held to golden `name` of `id`, or written as it with
/// `ATOMOS_BLESS=1`.
pub(crate) fn compare(id: &str, name: &str, picture: &Picture) {
    let path = path(id, name);
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("a golden directory");
        std::fs::write(&path, png::written(picture)).expect("a golden written");
        return;
    }
    let golden = png::read(&std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "golden {} unread: {}",
            path.display(),
            atomos_error::said(&error)
        )
    }));
    assert_eq!(
        (golden.width(), golden.height()),
        (picture.width(), picture.height()),
        "{name}: the size"
    );
    let worst = golden
        .pixels()
        .iter()
        .zip(picture.pixels())
        .map(|(expected, got)| expected.abs_diff(*got))
        .max()
        .unwrap_or(0);
    assert!(
        worst <= TOLERANCE,
        "{name}: a channel is {worst} off its golden"
    );
}
