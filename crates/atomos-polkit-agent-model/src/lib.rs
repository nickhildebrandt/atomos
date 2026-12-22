// SPDX-License-Identifier: GPL-3.0-or-later

//! The polkit authentication agent's model, without a screen: what GNOME
//! Shell's agent (`js/ui/components/polkitAgent.js`, `main`) and polkit's
//! agent library (`src/polkitagent/polkitagentsession.c`, polkit 128)
//! decide without GTK, GLib or a bus, ported to Rust (decision 0244).
//!
//! - [`helper`]: polkit's agent helper protocol, as its socket-activated
//!   helper speaks it (`/run/polkit/agent-helper.socket`, polkit 127 and
//!   later): the opening line pair, the escaped lines it says, and the
//!   answers written back, each bounded by the helper's own buffers;
//! - [`request`]: a request polkitd makes of the agent, bounded and judged
//!   before anything of it is shown;
//! - [`accounts`]: the identities polkitd offers, named from the account
//!   database, and the one GNOME Shell chooses first;
//! - [`placement`]: where a process is, by the control group the kernel
//!   says it is in -- the agent's own session's scope, its person's
//!   service manager, or elsewhere -- as sd-login places it for polkitd;
//! - [`conversation`]: one authentication's dialog, GNOME Shell's state
//!   machine: what each line of the helper and each act of the person
//!   changes on the screen;
//! - [`text`]: every message, untranslated, as GNOME Shell writes it or as
//!   the port adds it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accounts;
pub mod conversation;
pub mod helper;
pub mod placement;
pub mod request;
pub mod text;
