// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's own tests of what it lays out.

use atomos_journal::Priority;
use atomos_wayland::output::Scale;

use super::{Head, Output, laid_out};

/// A head of `name` and `model`, 320x240 at 60 Hz.
fn head(name: &str, model: &str, serial: u64) -> Head {
    Head {
        name: name.to_owned(),
        description: format!("{name}'s screen"),
        make: "atomos".to_owned(),
        model: model.to_owned(),
        size_millimetres: (0, 0),
        size: atomos_graphics::Size {
            width: 320,
            height: 240,
        },
        refresh_millihertz: 60_000,
        vblank_duration_us: 0,
        scale: Scale::ONE,
        serial,
    }
}

#[test]
fn a_head_whose_text_holds_a_nul_is_drawn_told_of_to_no_client_and_said() {
    // Partition: a head of texts the wire carries, and one whose model
    // holds a NUL, which no Wayland string can carry. Oracle: the wire's
    // grammar -- the head is driven and laid out in its place, no output
    // tells it as some other text, and a line says why.
    let (driven, outputs, untold) =
        laid_out(&[head("LEFT-1", "left", 1), head("RIGHT-1", "ri\0ght", 2)]);
    assert_eq!(driven.len(), 2);
    assert_eq!(driven[1].view.origin.x, 320);
    assert_eq!(
        outputs.iter().map(Output::name).collect::<Vec<_>>(),
        ["LEFT-1"]
    );
    assert_eq!(
        untold,
        [(
            Priority::Warning,
            "the head \"RIGHT-1\" is drawn and told of to no client: the text holds a NUL \
             at byte 2, which no Wayland string can carry"
                .to_owned()
        )]
    );
}
