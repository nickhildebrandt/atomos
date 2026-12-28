// SPDX-License-Identifier: Apache-2.0

//! The line's ninja: a `run` input of every meson recipe, which its plan
//! names to meson, and built by `CMake` itself.

use atomos_recipe::BASE;
use atomos_recipe::input::Use;
use atomos_recipe::plan::{NINJA, plan};
use atomos_recipe::system::Build;

use super::recipe;

/// Verifies: REQ-BUILD-783. Requirement: every meson recipe of the line
/// runs the line's ninja -- a `run` input of each, the one meson is told
/// by `NINJA` -- and no other recipe is told it; ninja itself is built by
/// `CMake` (the coordinator, 2026-12-30 16:50). Technique: every recipe of
/// the line. Oracle: the coordinator's ruling, and the meson recipes by
/// name.
#[test]
fn every_meson_recipe_runs_the_line_s_ninja() {
    let ninja = format!("{}/{NINJA}/usr/bin/ninja", atomos_recipe::key::INPUTS);
    let mut meson = Vec::new();
    for recipe in atomos_base_line::recipes().expect("the line's recipes") {
        let declared = (recipe.inputs.of(NINJA)).is_some_and(|input| input.used == Use::Run);
        let told =
            (plan(&recipe, &BASE).environment).contains(&("NINJA".to_owned(), ninja.clone()));
        let name = recipe.name.as_str().to_owned();
        if matches!(recipe.build, Build::Meson(_)) {
            assert!(declared && told, "{name}: declared {declared}, told {told}");
            meson.push(name);
        } else {
            assert!(!told, "{name} is no meson build");
        }
    }
    assert_eq!(
        meson,
        [
            "dav1d",
            "glib",
            "libdrm",
            "libglvnd",
            "libpsl",
            "libva",
            "mesa-clc",
            "mesa",
            "openh264",
            "opus",
            "systemd",
            "wayland-protocols",
            "wayland",
        ]
    );
    assert!(matches!(recipe(NINJA).build, Build::Cmake(_)));
}
