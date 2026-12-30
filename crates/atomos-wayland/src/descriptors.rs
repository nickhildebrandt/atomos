// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The descriptors a client has the compositor keep, counted in the
//! display's one ledger against one bound, [`crate::quota::DESCRIPTORS`]
//! (desktop-quality ST-7, rules R22.33).
//!
//! A client hands the compositor a descriptor with a request, and some
//! requests have it kept: a `wl_shm` pool keeps its file for as long as the
//! pool or a buffer of it lives ([`crate::shm`]), a DMA-BUF plane its
//! buffer for as long as the params object or the buffer made of it lives
//! ([`crate::linux_dmabuf`]). The descriptors a client sends and no request
//! has taken yet wait in its connection, counted in the same ledger by the
//! server's side of the wire (`atomos_wayland_server::Descriptors`): one
//! counter a client for the one resource, which a client cannot double by
//! mixing kinds or by sending descriptors beside messages that take none.
//!
//! So every kind is counted in the display's ledger. A descriptor is held
//! only as a `Kept`, which counts it while it lives and gives its place
//! back when it is closed. The bound is judged as a descriptor comes: past
//! it, its client is ended with `wl_display.no_memory`, as every bound of
//! [`crate::quota`] that ends a client ends it, and its descriptors closed.
//! A request hands the module that keeps its descriptor the very `Kept` it
//! was admitted as, its count going with it: what a module keeps is what
//! it was handed, never counted again.

/// What a client past [`crate::quota::DESCRIPTORS`] is told: the server's
/// own sentence, whether a request's descriptor or one sent beside none
/// went past it, said of its display (`wl_display#1: ` before it).
pub const EXHAUSTED: &str = atomos_wayland_server::bounds::EXHAUSTED;
