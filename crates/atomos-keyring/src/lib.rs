// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the machine's runtime vault, what it keeps there, and what
//! it gives the units systemd starts (decision 0033) and the table that says
//! which; the internal CA's intermediate it issues, and the watch over when it
//! and its root end (Q-201).
//!
//! A library beside the program so that a test can put the keyring on a bus of
//! its own, with a NetworkManager of its own, and ask it: the program's paths
//! are the image's, and only a file under `tests/` may start the bus (§3).
//! The program is `main.rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const VAULT: &str = "/usr/lib/atomos/vault";

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them. The program's own test
/// holds it to them, and the keyring module's oracle asks Debian which
/// package carries each.
pub const LINKED: [&str; 5] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libdbus-1.so.3",
    "libgcc_s.so.1",
    "libssl.so.3",
];

pub mod credentials;
pub mod give;
pub mod issue;
pub mod keep;
pub mod kept;
pub mod networkmanager;
pub mod peer;
pub mod periods;
pub mod secrets;
pub mod watch;
