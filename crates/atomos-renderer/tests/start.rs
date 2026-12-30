// SPDX-License-Identifier: Apache-2.0

//! A first frame, phase by phase: the display, the context, the programs
//! the frame needs given to the driver together, and the frame drawn and
//! finished. The phases' times are recorded and said, never judged here:
//! a speed bound judged on llvmpipe is liveness only, and the start's
//! figures are the laptop's claim (design §4.1; uigbmprobe).

mod common;

use std::time::Instant;

use atomos_graphics::Display;
use atomos_renderer::{Kind, Renderer};
use atomos_scene::{Item, Outline, Radii, Rectangle, RoundedRectangle};

use common::{area, opaque, scene};

/// Verifies: REQ-RENDERER-2. Technique: scenario. Oracle: specification (the programs the first frame names).
#[test]
fn a_first_frame_links_only_what_it_draws_with_and_says_its_phases() {
    let started = Instant::now();
    let display = Display::surfaceless().expect("the surfaceless display");
    let displayed = started.elapsed();
    let mut renderer = Renderer::new(&display).expect("a renderer");
    let made = started.elapsed();
    let first = scene(
        area(0, 0, 360, 640),
        vec![
            Item::Rectangle(Rectangle {
                area: area(0, 0, 360, 640),
                colour: opaque(0xfa, 0xfa, 0xfb),
            }),
            Item::RoundedRectangle(RoundedRectangle {
                outline: Outline::new(area(12, 12, 348, 84), Radii::uniform(12 * 64)),
                colour: opaque(0xff, 0xff, 0xff),
            }),
        ],
    );
    renderer.prepare(&first, (360, 640)).expect("prepared");
    let issued = started.elapsed();
    assert_eq!(
        renderer.issued(),
        [Kind::Quad],
        "the one program it draws with"
    );
    let mut target = common::target(&mut renderer, 360, 640);
    let counts = renderer.draw(&first, &mut target).expect("drawn");
    renderer.context().finish().expect("finished");
    let finished = started.elapsed();
    assert_eq!(renderer.issued(), [Kind::Quad]);
    assert_eq!(counts.programs_bound, 1);
    let parallel = renderer.context().compiles_in_parallel();
    println!(
        "first frame on {}: display {displayed:?}, context {:?}, programs issued {:?}, \
         drawn and finished {:?}; parallel compile {parallel}",
        renderer.context().name(),
        made.saturating_sub(displayed),
        issued.saturating_sub(made),
        finished.saturating_sub(issued),
    );
}
