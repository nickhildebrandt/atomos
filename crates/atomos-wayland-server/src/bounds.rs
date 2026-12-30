// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What one client may make the server hold of its connection, each a
//! named constant (desktop-quality ST-7, rules R22.33): the descriptors it
//! has the server keep, and the events queued for it that it has not read.
//! Past a bound the client is ended, and no other: the descriptors it sent
//! are closed and its queue dropped. `atomos_wayland::quota` names them
//! beside the protocols' own bounds and counts them into what the
//! compositor's unit may open.

/// Descriptors of its own one client may have the server keep, of every
/// kind together -- those it sent that no request has taken yet, queued in
/// its connection, and those a request had the compositor keep: a `wl_shm`
/// pool's file, a DMA-BUF plane ([`crate::Descriptors`]); past it, the
/// client is ended with `wl_display.no_memory` and the descriptor closed.
/// One counter for the one resource: a client cannot take twice the bound
/// by sending descriptors beside messages that take none. GTK holds a few
/// buffers a window, of one to four planes each, or a pool a buffer where
/// it draws in software; a video player a few dozen planes.
pub const DESCRIPTORS: usize = 256;

/// What a client past [`DESCRIPTORS`] is told, whatever its descriptors
/// came beside -- requests that keep them, or messages that take none: one
/// condition, one sentence, said of its display (`wl_display#1: ` before
/// it).
pub const EXHAUSTED: &str = "the client keeps more descriptors than the compositor keeps for one";

/// Bytes of events the server may hold queued for one client beyond what
/// its socket takes, not yet sent: the buffer grows to it as libwayland
/// 1.23's does, and past it the client is ended without a word -- it is
/// not reading -- which the connection's end says
/// ([`crate::DisconnectReason::Backlogged`]). desktop-quality ST-7 sets it
/// at 1 MiB: a shell component bound late is told the whole desktop at
/// once, a window's title and application id of up to 1,279 bytes each
/// (`atomos_wayland::quota`), hundreds of windows beside the socket's own
/// buffer.
pub const OUTGOING_BYTES: usize = 1024 * 1024;

/// Descriptors of the server's own it may hold queued for one client, not
/// yet sent -- each a duplicate in its table until it is sent: a keymap, a
/// format table, a selection's pipe. Past it, as past [`OUTGOING_BYTES`],
/// the client is ended. A client reading as it should holds none queued
/// for longer than a frame.
pub const OUTGOING_DESCRIPTORS: usize = 64;

/// Bytes of a client's requests the server reads into at once: the longest
/// message the protocol carries ([`crate::wire::LONGEST`]), so that a
/// message whose length the wire allows always fits once those before it
/// are read.
pub const INCOMING_BYTES: usize = crate::wire::LONGEST;

/// The most bytes an interface's name and the name of one of its requests
/// or events take together in any protocol the compositor serves -- 55 for
/// `wp_single_pixel_buffer_manager_v1` and `create_u32_rgba_buffer`. With
/// it, a ten-digit id and [`VERSIONS`], each of the server's refusals stays
/// within the 127 bytes of words a `wl_display.error` carries (the client
/// module's tests); the tables' test of `atomos-wayland-protocols` holds
/// every interface it compiles to it, and to [`VERSIONS`].
pub const NAMES_BYTES: usize = 55;

/// The highest version of an interface of any protocol the compositor
/// serves, as a bound of two digits, which the refusals' words are held to
/// as [`NAMES_BYTES`] says.
pub const VERSIONS: u32 = 99;
