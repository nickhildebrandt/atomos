// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The session's own tests of what it lays out and of what a frame it
//! draws records.

use std::path::Path;

use atomos_display_scale::Scale;
use atomos_journal::Priority;
use atomos_journal::message::compositor::{BOUND, CLIENT_PID, COMPOSITOR_OUTPUT_NOT_TOLD};
use atomos_wayland::clients::Dropped;
use atomos_wayland::output::Output;

use super::{Drawing, Drawn, Drew, FrameRecord, Head, Target, disconnection, laid_out};
use crate::frame_record::Clocks;
use crate::frame_record::{Carried, Renderer};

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
        crtc: 0,
        device: None,
    }
}

/// Verifies: FL-15. Technique: partition. Oracle: specification -- a
/// frame that drew nothing has no record; one drawn takes its fences
/// into its record and is said once as unreported.
#[test]
fn a_frame_drawn_takes_its_fences_and_is_said_once_and_one_that_drew_nothing_has_no_record() {
    let mut frames = FrameRecord::new(&[head("LEFT-1", "left", 1)], Renderer::Gpu, None, 0);
    let mut nothing = Drew::Nothing;
    nothing.fenced(Drawing::Finished(5));
    assert_eq!(nothing, Drew::Nothing);
    let clocks = Clocks::under(Path::new("/nonexistent"));
    assert_eq!(frames.set_detail(Some(clocks)), None);
    let target = Target {
        count: 1,
        presentation_time_us: Some(16_000),
        is_target: true,
        deadline_us: Some(12_000),
    };
    let detail = frames.detail(0, &target, Some(1_000), || 1_000);
    assert!(detail.is_some());
    let mut drew = Drew::Content(Drawn {
        carried: Carried {
            changed_us: 1_000,
            budget_us: 4_000,
        },
        started_us: 1_000,
        committed_us: 3_000,
        failed: false,
        fenced_us: None,
        detail,
    });
    drew.fenced(Drawing::Finished(5_000));
    nothing.unreported(&mut frames);
    assert_eq!(frames.take_lines(true), None);
    drew.unreported(&mut frames);
    drew.unreported(&mut frames);
    let Drew::Content(drawn) = drew else {
        panic!("a frame drawn is no longer one: {drew:?}");
    };
    assert_eq!((drawn.fenced_us, drawn.detail), (Some(5_000), None));
    let said = frames.take_lines(true).unwrap_or_default();
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(said.contains("\"drawn_us\":5000"), "{said}");
    assert!(said.contains("\"presented\":null"), "{said}");
}

/// Verifies: FL-15. Technique: boundary -- a fence's time before,
/// at and after the frame's drawing began. Oracle: specification --
/// `drawn_us` is when the GPU finished the frame, which cannot be before
/// it began; a time before is the kernel's stub fence of a buffer the
/// processor drew, and the record holds none.
#[test]
fn a_fence_s_time_before_the_frame_s_drawing_began_is_no_time_of_it() {
    let fenced = |at_us| {
        let mut drew = Drew::Content(Drawn {
            carried: Carried {
                changed_us: 9_000,
                budget_us: 4_000,
            },
            started_us: 10_000,
            committed_us: 12_000,
            failed: false,
            fenced_us: None,
            detail: None,
        });
        drew.fenced(Drawing::Finished(at_us));
        let Drew::Content(drawn) = drew else {
            panic!("a frame drawn is no longer one: {drew:?}");
        };
        drawn.fenced_us
    };
    assert_eq!(fenced(9_146), None);
    assert_eq!(fenced(9_999), None);
    assert_eq!(fenced(10_000), Some(10_000));
    assert_eq!(fenced(14_000), Some(14_000));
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
    assert_eq!(untold.len(), 1, "{untold:?}");
    let (priority, message, line) = &untold[0];
    assert_eq!(
        (*priority, message.name),
        (Priority::Warning, COMPOSITOR_OUTPUT_NOT_TOLD.name)
    );
    // The head, and why.
    assert_eq!(
        line,
        "the head \"RIGHT-1\" is drawn and told of to no client: the text holds a NUL \
         at byte 2, which no Wayland string can carry"
    );
}

/// Requirement: a disconnected client's entry names its bound as a
/// field, and its process where the kernel said it, and no process
/// where it did not (decision 0256 §2). Technique: the two cases of a
/// process. Oracle: the fields written out.
#[test]
fn a_disconnection_names_its_process_only_where_the_kernel_said_it() {
    let dropped = Dropped::Objects {
        pid: None,
        objects: 65_537,
    };
    let names = |fields: Vec<(atomos_journal::entry::FieldName, &str)>| {
        fields
            .into_iter()
            .map(|(name, value)| (name.word().to_owned(), value.to_owned()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(disconnection(&dropped, None)),
        [(BOUND.word().to_owned(), "objects".to_owned())]
    );
    assert_eq!(
        names(disconnection(&dropped, Some("7"))),
        [
            (BOUND.word().to_owned(), "objects".to_owned()),
            (CLIENT_PID.word().to_owned(), "7".to_owned())
        ]
    );
}
