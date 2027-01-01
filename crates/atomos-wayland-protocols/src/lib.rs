// SPDX-License-Identifier: Apache-2.0

//! The Wayland protocols the atomos Desktop speaks, as Rust generated from
//! their XML and checked in (roadmap M22.74, the owner's decision of
//! 2026-12-21).
//!
//! Everything under `src/generated/` is written by `cargo xtask build
//! generated wayland` from the XML in `protocols/`, each file pinned by its
//! SHA-256 in `protocols/pins.yaml`, and is never edited by hand: a
//! change the atomos Desktop needs is made in a thin layer of its own above
//! it -- `atomos-wayland`'s modules for a compositor -- or in the generator,
//! `atomos-wayland-scanner`. Stage 2 generates the code again from the
//! pinned XML and holds every file to it byte for byte (`cargo xtask
//! validate generated`).
//!
//! Each protocol is a module of the name its pin gives it -- `wayland`,
//! `xdg_shell`, `ext_idle_notify`, `desktop_shell`, `atomos_motion`,
//! `atomos_keys` and `atomos_protected_surface` for atomos's own
//! `atomos_desktop_shell_v1`, `atomos_motion_v1`, `atomos_keys_v1` and
//! `atomos_protected_surface_v1` -- a surface left out of every capture of
//! the screen --, whose XML is written in `protocols/` and names no upstream
//! release, `text_input` -- by which a field says what it holds, a
//! password's among them (decision 0303) -- and the protocols the
//! compositor serves beyond them: `viewporter`,
//! `presentation_time`, `fractional_scale`, `xdg_activation`,
//! `ext_session_lock`, `security_context`, `primary_selection` -- the
//! selection a middle click pastes -- `ext_data_control`, the clipboard
//! history's view of both selections, `atomos_clipboard_history` for
//! atomos's own `atomos_clipboard_history_v1`, by which the history keeps
//! what was copied after its program closed, `pointer_gestures`, a
//! touchpad's swipe, pinch and hold, `pointer_constraints` and
//! `relative_pointer`, the pointer locked or confined to a surface and its
//! motion told unaccelerated, `tablet`, a drawing tablet's styli and pads,
//! `xdg_toplevel_tag` and `xdg_session_management` -- which window of its
//! application a window is, and its client's session of windows, by which
//! each is given back its layout --, `xdg_dialog`, a window marked as a
//! modal dialog of the window it belongs to, the three that pace a client's
//! frames: `fifo`, `commit_timing` and `tearing_control`, and
//! `single_pixel_buffer` and `alpha_modifier`:
//! `interfaces` holds each interface's table, which `wayland-backend` reads
//! its messages by; `server`, with the feature `server`, holds each
//! interface's server side on `atomos-wayland-server`; `client`, with the feature
//! `client`, its client side on `wayland-client`. The core protocol's client side is not generated:
//! `wayland-client` holds it itself, for the display and the registry its
//! connection hands out (`wayland_client::protocol`).
//!
//! Beside the generated code, three modules are written by hand: [`role`],
//! the roles a program plays towards the compositor, which the compositor
//! and the programs that play them both read; [`selection`], the mark of a
//! secret a selection's source offers, which the programs that copy offer
//! and the compositor reads; and [`WireString`], the
//! string every generated method sends -- one the wire can carry, refused
//! where it is made if it holds a NUL.

#![forbid(unsafe_code)]

// Generated, and formatted by the generator: rustfmt leaves it as it is
// written, so that the files are byte for byte what the generator writes.
#[rustfmt::skip]
mod generated;

pub mod role;
pub mod selection;
mod wire;

pub use generated::*;
pub use wire::{InteriorNul, NotUtf8, WireString};
