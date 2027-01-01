// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the atomos Network Manager's request for a network's
//! secret, by the network plan (roadmap M21.25); the device vault, what it keeps there, and what
//! it gives the units systemd starts (decision 0033) and the table that says
//! which; the internal CA's intermediate it issues, and the watch over when it
//! and its root end (Q-201); before any of it, the early key that opens
//! the datasets the vault itself needs first (Q-399); and the device's own
//! unlock key as the TPM keeps it, opened by the keyring itself from its
//! seal on the ESP (decision 0258 as amended 2026-12-23), or as a
//! passphrase reaches it, wrapped on the ESP under the image's key
//! (D-20261224-0120); its configuration,
//! which says the periods it issues and watches by (Q-266); and, where the
//! vault does not open, the machine running without it (Q-499, roadmap
//! M7.34).
//!
//! A library beside the program so that a test can put the keyring on a bus of
//! its own, with a NetworkManager of its own, and ask it: the program's paths
//! are the image's, and only a file under `tests/` may start the bus (§3).
//! The program is `main.rs`; its command line's tree, by which it reads its
//! words, is [`command_line`].

#![forbid(unsafe_code)]

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const VAULT: &str = "/usr/lib/atomos/vault";

/// Where the kernel shows the processes, the control group of each among
/// them: which unit of the system's manager asks the keyring is read there,
/// by the pidfd of the process that asks (`atomos-peer`, decision 0216).
pub const PROCESSES: &str = "/proc";

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them -- the C library,
/// OpenSSL, and the TPM Software Stack it opens the vault's seal through
/// (decision 0074 as amended 2026-12-23). The program's own test holds it
/// to them, and the keyring module's oracle asks Debian which package
/// carries each.
pub const LINKED: [&str; 7] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libssl.so.3",
    "libtss2-esys.so.0",
    "libtss2-mu.so.0",
    "libtss2-rc.so.0",
];

pub mod command_line;
pub mod configuration;
pub mod credentials;
pub mod decided;
pub mod device_vault;
mod dials;
pub mod early;
pub mod ended;
pub mod give;
pub mod host_key;
pub mod issue;
pub mod journal;
pub mod keep;
pub mod networkmanager;
pub mod networks;
pub mod periods;
pub mod sealed;
pub mod secrets;
mod serving;
pub mod state;
pub mod watch;
pub mod wrapped;
