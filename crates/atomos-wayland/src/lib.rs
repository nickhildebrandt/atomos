// SPDX-License-Identifier: Apache-2.0
//
// From Smithay (commit c1328901) by Victor Berger, Victoria Brekenfeld and
// the Smithay contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; cut and restructured for atomos as decision 0112
// records.

//! The Wayland protocol as the atomos compositor serves it: atomos's own
//! trimmed fork of Smithay's protocol frontend (decision 0112).
//!
//! A client speaks to the compositor through objects -- surfaces, buffers,
//! windows -- and each module here holds one protocol's objects and their
//! state machines: [`compositor`] the surfaces and their subsurface trees,
//! [`shm`] buffers in shared memory, [`output`] the screens, [`xdg`]
//! windows and popups, [`seat`] the keyboard and the pointer,
//! [`data_device`] the bookkeeping of copy and paste, [`socket`] the
//! listening socket; [`layer_shell`] the shell's surfaces on the output's
//! layers, [`session_lock`] the lock screen, [`activation`] one window
//! handing another the focus, [`presentation`] when a frame was shown,
//! [`viewporter`] a surface's crop and scale, [`fractional_scale`] the
//! scale a surface is asked to draw at, and [`security_context`] the
//! sandboxes' own sockets.
//! [`access`] decides which client sees which of them: the public socket
//! sees no privileged global, and each privileged one belongs to the roles
//! of the shell its table names (rules R22.34). The compositor's
//! state type implements each module's handler trait and delegates the
//! protocol's dispatch to the module with its `delegate_*` macro, as Smithay
//! does.
//!
//! With the `harness` feature, its `harness` module holds a reference compositor
//! and a client driven from bytes, which the fuzz targets drive each
//! protocol with; no program enables it.
//!
//! What it does not do: draw. Pixels are the compositor's, through
//! `atomos-graphics`; this crate holds no `unsafe` code and maps no client
//! memory ([`shm`]).
//!
//! What the fork changed, against Smithay at the commit it was taken from,
//! is in each module's `//!` and in the porting record
//! (`docs/desktop/ports/compositor.md`): every bound of [`quota`], no
//! `SIGBUS` handler, no fatal `accept(2)`, no lock unwrapped, no type-erased
//! state.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod access;
pub mod activation;
pub mod compositor;
pub mod data_device;
pub mod fractional_scale;
pub mod geometry;
#[cfg(feature = "harness")]
pub mod harness;
pub mod layer_shell;
mod locking;
pub mod output;
pub mod presentation;
pub mod quota;
pub mod seat;
pub mod security_context;
pub mod serial;
pub mod session_lock;
pub mod shm;
pub mod socket;
pub mod viewporter;
pub mod xdg;
