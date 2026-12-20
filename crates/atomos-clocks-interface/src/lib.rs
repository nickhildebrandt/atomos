// SPDX-License-Identifier: GPL-3.0-or-later

//! What Clocks and its alarm service share (decision 0138), written once
//! for both (CONTRIBUTING §5d rule 28), as neither program's library may be
//! the other's dependency (rule 4):
//!
//! - [`interface`]: the service's interface on the session bus -- its
//!   names, its introspection, its calls and its refusals;
//! - [`records`]: the engine's records as `GVariant`s, the form they take
//!   on the bus and in the files;
//! - [`files`]: the files of a person's state, where they are, their types
//!   and their form, and the boot their times since boot count in;
//! - [`messages`]: the service's messages, which Clocks' translation
//!   template lists.
//!
//! The records' meaning is the engine's ([`atomos_clocks_model::record`]).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod files;
pub mod interface;
pub mod messages;
pub mod records;
