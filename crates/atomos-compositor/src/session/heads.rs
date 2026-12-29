// SPDX-License-Identifier: GPL-3.0-or-later

//! The heads of a screen as the session drives them: laid side by side,
//! each with its clock, the outputs clients are told of, and the logical
//! space they make together.

use std::collections::VecDeque;

use atomos_journal::Priority;
use atomos_journal::entry::Deferred;
use atomos_journal::message::compositor::COMPOSITOR_OUTPUT_NOT_TOLD;
use atomos_wayland::geometry::{Logical, Point, Rectangle, Size, Transform};
use atomos_wayland::output::{Identity, Mode, Output, State};
use atomos_wayland_protocols::{InteriorNul, WireString};

use super::{DrawingSaid, Driven, Head};
use crate::desktop::Before;
use crate::frame_clock::FrameClock;
use crate::paint::View;

/// The screen's logical space as a capture and an absolute pointer take
/// it: the rectangle of every head's area, in logical pixels.
pub(super) fn screen_space(heads: &[Driven]) -> Rectangle<Logical> {
    heads
        .iter()
        .map(|head| head.view.area())
        .reduce(Rectangle::union)
        .unwrap_or_default()
}

/// The heads `heads` of a screen as the session drives them, each with a
/// new clock, laid side by side from the left at the tops, the outputs
/// clients are told of, and a line for each head that is drawn but told of
/// to no client: one whose name, description, make or model holds a NUL,
/// which no Wayland string carries. The screens' texts are a connector's
/// name and an EDID's printable ASCII, so none holds one; the line says it
/// where a screen ever gives one.
pub(super) fn laid_out(heads: &[Head]) -> (Vec<Driven>, Vec<Output>, Vec<Deferred>) {
    let mut left = 0_i32;
    let mut driven = Vec::new();
    let mut outputs = Vec::new();
    let mut untold = Vec::new();
    for head in heads {
        let size = Size::new(
            i32::try_from(head.size.width).unwrap_or(i32::MAX),
            i32::try_from(head.size.height).unwrap_or(i32::MAX),
        );

        let millimetres = |value: u32| i32::try_from(value).unwrap_or_default();
        let state = State {
            mode: Mode {
                size,
                refresh: i32::try_from(head.refresh_millihertz).unwrap_or(i32::MAX),
            },
            transform: Transform::Normal,
            scale: head.scale,
            location: Point::new(left, 0),
        };
        // The next to its right, by its logical width.
        left = left.saturating_add(state.logical_size().width);
        driven.push(Driven {
            name: head.name.clone(),
            serial: head.serial,
            clock: FrameClock::new(head.refresh_millihertz, head.vblank_duration_us),
            waiting: VecDeque::new(),
            view: View::of(&state),
            dirty: true,
            lock_shown: false,
            drawing: DrawingSaid::Nothing,
            drawn_alone: false,
            shown_alone: false,
            before: Before::Unchanged,
        });
        let told = (|| {
            Ok::<_, InteriorNul>((
                WireString::new(&head.name)?,
                WireString::new(&head.description)?,
                WireString::new(&head.make)?,
                WireString::new(&head.model)?,
            ))
        })();
        match told {
            Ok((name, description, make, model)) => outputs.push(Output::new(
                Identity {
                    name,
                    description,
                    make,
                    model,
                    size_millimetres: Size::new(
                        millimetres(head.size_millimetres.0),
                        millimetres(head.size_millimetres.1),
                    ),
                },
                state,
            )),
            Err(refused) => untold.push(Deferred::new(
                Priority::Warning,
                &COMPOSITOR_OUTPUT_NOT_TOLD,
                format!(
                    "the head {:?} is drawn and told of to no client: {}",
                    head.name,
                    atomos_error::said(&refused)
                ),
            )),
        }
    }
    (driven, outputs, untold)
}
