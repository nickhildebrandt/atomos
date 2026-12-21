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
//! listening socket, and [`clients`] each client dispatched on its own, so
//! that a client's failure ends that client alone. The compositor's
//! state type implements each module's handler trait and delegates the
//! protocol's dispatch to the module with its `delegate_*` macro, as Smithay
//! does.
//!
//! What it does not do: draw. Pixels are the compositor's, through
//! `atomos-graphics`; this crate holds no `unsafe` code and maps no client
//! memory ([`shm`]).
//!
//! What the fork changed, against Smithay at the commit it was taken from,
//! is in each module's `//!` and in the porting record
//! (`docs/desktop/ports/compositor.md`): every bound of [`quota`], no
//! `SIGBUS` handler, no fatal `accept(2)`, no lock unwrapped, no type-erased
//! state, and no panic of a handler, in a request or as a client's objects
//! are destroyed, that reaches past its client -- unless it leaves the
//! backend's own state broken, which ends the session ([`clients`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod clients;
pub mod compositor;
pub mod data_device;
pub mod geometry;
mod locking;
pub mod output;
pub mod quota;
pub mod seat;
pub mod serial;
pub mod shm;
pub mod socket;
pub mod xdg;
