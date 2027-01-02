// SPDX-License-Identifier: GPL-3.0-or-later

//! A screen a test's headless session drew, held to its golden picture by
//! the one comparison of pictures (`atomos_testkit::golden::picture`),
//! blessed only by `ATOMOS_BLESS=1` (§5d rule 32): no toolkit between the
//! screen and its reference. A run that records the look's references
//! records the screen as it is in their place
//! (`atomos_testkit::golden::record`, measurement 0425).

use std::path::PathBuf;

use atomos_png::picture::Pixels;
use atomos_testkit::golden::picture::{self, Keeping, Png};
use atomos_testkit::golden::record;

use super::world::World;

/// The largest difference of a channel a screen may have from its
/// reference and still be the same screen: the window tests' tolerance
/// (`atomos_desktop_testkit::picture::TOLERANCE`), which the screens were
/// held to while they were compared through the window tests' kit, so
/// that no verdict moved with the comparison.
pub(crate) const TOLERANCE: u8 = 8;

/// The screen of `world`, `width` x `height` pixels, held to the golden
/// picture `name` of this crate's `tests/golden/<topic>/`, as a PNG file.
pub(crate) fn golden(world: &mut World, (width, height): (u32, u32), topic: &str, name: &str) {
    let rgba = world.session.screen().read().expect("the screen read back");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(topic)
        .join(format!("{name}.png"));
    let screen = Pixels {
        width,
        height,
        rgba,
    };
    let recorded = record::recorded(&screen, &path)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if recorded {
        return;
    }
    picture::held_to(&screen, &path, &Png, TOLERANCE, &Keeping::in_the_run(None))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
