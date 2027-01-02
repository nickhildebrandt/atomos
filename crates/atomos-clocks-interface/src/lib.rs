// SPDX-License-Identifier: GPL-3.0-or-later

//! What Clocks and its alarm service share (decision 0138), written once
//! for both (CONTRIBUTING §5d rule 28), as neither program's library may be
//! the other's dependency (rule 4):
//!
//! - [`interface`]: the service's interface on the session bus -- its
//!   names, its description, its calls, answers and signal as the
//!   messages `atomos-dbus` carries, and its refusals;
//! - [`records`]: the engine's records as D-Bus values, the form they take
//!   on the bus;
//! - [`files`]: the files of a person's state, where they are, their form
//!   -- one CBOR item each -- and the boot their times since boot count
//!   in;
//! - [`messages`]: the service's messages, which Clocks' translation
//!   template lists.
//!
//! The records' meaning is the engine's ([`atomos_clocks_model::record`]).

#![forbid(unsafe_code)]

pub mod files;
pub mod interface;
pub mod messages;
pub mod records;
