// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's side of a touchpad's gestures: each event of its swipe,
//! pinch and hold objects told as a line among the pointer's, surfaces by
//! their protocol ids -- `swipe begin 3 4`, `pinch update 1 -2 1.5 0`,
//! `hold end cancelled` -- so that a test reads a gesture in its order
//! with the pointer's entries and leaves.

use atomos_wayland_protocols::pointer_gestures::client::{
    zwp_pointer_gesture_hold_v1, zwp_pointer_gesture_pinch_v1, zwp_pointer_gesture_swipe_v1,
    zwp_pointer_gestures_v1,
};
use wayland_client::{Connection, Dispatch, QueueHandle, delegate_noop};

use super::world::{Told, id};

/// How an end is told: `cancelled` where it was.
fn ending(cancelled: i32) -> &'static str {
    if cancelled == 0 { "ended" } else { "cancelled" }
}

delegate_noop!(Told: ignore zwp_pointer_gestures_v1::ZwpPointerGesturesV1);

impl Dispatch<zwp_pointer_gesture_swipe_v1::ZwpPointerGestureSwipeV1, ()> for Told {
    fn event(
        told: &mut Self,
        _swipe: &zwp_pointer_gesture_swipe_v1::ZwpPointerGestureSwipeV1,
        event: zwp_pointer_gesture_swipe_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(match event {
            zwp_pointer_gesture_swipe_v1::Event::Begin {
                surface, fingers, ..
            } => format!("swipe begin {} {fingers}", id(&surface)),
            zwp_pointer_gesture_swipe_v1::Event::Update { dx, dy, .. } => {
                format!("swipe update {dx} {dy}")
            }
            zwp_pointer_gesture_swipe_v1::Event::End { cancelled, .. } => {
                format!("swipe end {}", ending(cancelled))
            }
        });
    }
}

impl Dispatch<zwp_pointer_gesture_pinch_v1::ZwpPointerGesturePinchV1, ()> for Told {
    fn event(
        told: &mut Self,
        _pinch: &zwp_pointer_gesture_pinch_v1::ZwpPointerGesturePinchV1,
        event: zwp_pointer_gesture_pinch_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(match event {
            zwp_pointer_gesture_pinch_v1::Event::Begin {
                surface, fingers, ..
            } => format!("pinch begin {} {fingers}", id(&surface)),
            zwp_pointer_gesture_pinch_v1::Event::Update {
                dx,
                dy,
                scale,
                rotation,
                ..
            } => format!("pinch update {dx} {dy} {scale} {rotation}"),
            zwp_pointer_gesture_pinch_v1::Event::End { cancelled, .. } => {
                format!("pinch end {}", ending(cancelled))
            }
        });
    }
}

impl Dispatch<zwp_pointer_gesture_hold_v1::ZwpPointerGestureHoldV1, ()> for Told {
    fn event(
        told: &mut Self,
        _hold: &zwp_pointer_gesture_hold_v1::ZwpPointerGestureHoldV1,
        event: zwp_pointer_gesture_hold_v1::Event,
        (): &(),
        _connection: &Connection,
        _handle: &QueueHandle<Self>,
    ) {
        told.heard.push(match event {
            zwp_pointer_gesture_hold_v1::Event::Begin {
                surface, fingers, ..
            } => format!("hold begin {} {fingers}", id(&surface)),
            zwp_pointer_gesture_hold_v1::Event::End { cancelled, .. } => {
                format!("hold end {}", ending(cancelled))
            }
        });
    }
}
