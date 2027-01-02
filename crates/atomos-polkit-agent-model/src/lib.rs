// SPDX-License-Identifier: GPL-3.0-or-later

//! The model of GNOME Shell's authentication dialog, without a screen: what
//! GNOME Shell's agent (`js/ui/components/polkitAgent.js`, `main`) decides
//! without GTK, GLib or a bus, ported to Rust (decision 0244). There are
//! no agents on atomos (decision 0297, point 4): the polkit agent's
//! program, its helper protocol and its registration are gone
//! (polkitagentout, 2027-01-02), and this model waits for the protected
//! dialog, which renames it (roadmap M22.229).
//!
//! - [`accounts`]: the identities a person may authenticate as, named from
//!   the account database, and the one GNOME Shell chooses first;
//! - [`conversation`]: one authentication's dialog, GNOME Shell's state
//!   machine: what each of PAM's messages and each act of the person
//!   changes on the screen;
//! - [`text`]: every message, untranslated, as GNOME Shell writes it or as
//!   the port adds it.

#![forbid(unsafe_code)]

pub mod accounts;
pub mod conversation;
pub mod text;
