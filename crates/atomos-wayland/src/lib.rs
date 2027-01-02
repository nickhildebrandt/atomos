// SPDX-License-Identifier: Apache-2.0

//! Follows `smithay`: `src/wayland/mod.rs`; cut and restructured for atomos.
//!
//! The Wayland protocol as the atomos compositor serves it (decisions 0112
//! and 0149).
//!
//! A client speaks to the compositor through objects -- surfaces, buffers,
//! windows -- and each module here holds one protocol's objects and their
//! state machines: [`compositor`] the surfaces and their subsurface trees,
//! [`shm`] buffers in shared memory, [`linux_dmabuf`] buffers a client
//! draws on its GPU, [`descriptors`] the one count of what both keep of a
//! client's, [`retained`] the one count of the bytes of what a client says
//! that the compositor keeps, [`output`] the screens, [`xdg`]
//! windows and popups, [`seat`] the keyboard, the pointer -- locked or
//! confined by a program, and its motion told as the device moved --, a
//! touchpad's gestures and a touch screen -- and with `atomos_keys_v1`
//! each key as the compositor resolved and composed it --, [`tablet`]
//! drawing tablets, their tools and pads,
//! [`data_device`] copy and paste through the clipboard and drag and drop,
//! [`primary_selection`] the selection a middle click pastes, both served
//! by the one implementation of a selection in [`selection`] -- offered to
//! the client with the keyboard's focus alone, never held by the
//! compositor --, [`data_control`] the clipboard history's view of both,
//! [`clipboard_history`] the history's keeping of a copy past its program,
//! [`text_input`] a client's text field and whether it holds a secret,
//! [`shell`] atomos's private protocol with its own shell's
//! components, [`socket`] the listening socket, and [`clients`] each client
//! dispatched on its own, so that a client's failure ends that client
//! alone; [`session_lock`] the lock screen, [`activation`] one window
//! handing another the focus, [`presentation`] when a frame was shown,
//! [`viewporter`] a surface's crop and scale, [`fractional_scale`] the
//! scale a surface is asked to draw at, [`fifo`] and [`commit_timing`]
//! the constraints that hold a content update in its surface's queue until
//! a refresh or a time, [`tearing_control`] whether a surface may be shown
//! torn, [`toplevel_tag`] which of its application's windows a window is,
//! [`dialog`] a window marked as a modal dialog of the window it belongs
//! to, [`session_management`] a client's session of windows whose layouts
//! the compositor keeps, [`single_pixel_buffer`] a buffer of one colour,
//! [`alpha_modifier`] the factor a surface is drawn at, [`motion`] the
//! desktop's motions an app's layers run in the compositor
//! (`atomos_motion_v1`, atomos's own), [`protected_surface`] a surface
//! its client marks left out of every capture of the screen
//! (`atomos_protected_surface_v1`, atomos's own), and [`security_context`] the
//! sandboxes' own sockets. [`access`] decides which client sees which of
//! them: the public socket sees no privileged global, and each privileged
//! one belongs to the roles of the shell its table names (rules R22.34).
//! [`naming`] names a client in the compositor's journal by who gave the
//! name -- the role it granted, a sandbox's id, an app's own claim --, a
//! name another gave quoted whole (roadmap M22.616).
//! The compositor's state type implements each module's handler trait and
//! delegates the protocol's dispatch to the module with its `delegate_*`
//! macro.
//!
//! With the `harness` feature, its `harness` module holds a reference compositor
//! and a client driven from bytes, which the fuzz targets drive each
//! protocol with, and whose compositor alone, by the `reference` feature,
//! another crate's pair test runs real clients against; no build root of
//! the main workspace turns `harness` on (`fuzzing-only`, C-CRYPTO-3).
//!
//! What it does not do: draw. Pixels are the compositor's, through
//! `atomos-graphics`; this crate holds no `unsafe` code and maps no client
//! memory ([`shm`]).
//!
//! What it guarantees the compositor: every bound of [`quota`] holds; no
//! signal handler is installed, as no pool is mapped ([`shm`]); a failure
//! to accept a connection is never fatal ([`socket`]); no lock is
//! unwrapped, and a poisoned one is taken as any other; every state is
//! typed, none found by its type at run time; and no panic of a handler,
//! in a request or as a client's objects are destroyed, reaches past its
//! client ([`clients`]). The record `ATTRIBUTION.md` says what it changed
//! against its upstream.

#![forbid(unsafe_code)]

pub mod access;
pub mod activation;
pub mod alpha_modifier;
pub mod clients;
pub mod clipboard_history;
pub mod commit_timing;
pub mod compositor;
pub mod data_control;
pub mod data_device;
pub mod descriptors;
pub mod dialog;
pub mod fifo;
pub mod fractional_scale;
pub mod geometry;
#[cfg(feature = "reference")]
pub mod harness;
pub mod linux_dmabuf;
mod locking;
pub mod motion;
pub mod naming;
pub mod output;
pub mod presentation;
pub mod primary_selection;
pub mod protected_surface;
pub mod quota;
pub mod retained;
pub mod seat;
pub mod security_context;
pub mod selection;
pub mod serial;
pub mod session_lock;
pub mod session_management;
pub mod shell;
pub mod shm;
pub mod single_pixel_buffer;
pub mod socket;
pub mod tablet;
pub mod tearing_control;
pub mod text_input;
pub mod toplevel_tag;
pub mod viewporter;
pub mod xdg;
