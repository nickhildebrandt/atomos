// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the device vault, what it keeps there, and what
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
//! The program is `main.rs`.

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
    "libtss2-tctildr.so.0",
];

/// What a person is asked for the passphrase of the vault of the machine
/// called `machine`, typed in the layout `keyboard` -- the configuration's
/// code: one line, as the agents' question has one, so that the layout is
/// said before the request on the row the agents show -- and that on a
/// serial line the terminal's own layout applies, since every agent shows
/// the one question and the line's takes no keymap of the machine's. A
/// prompt, so it ends with a colon; what systemd's agents add after it --
/// `(press TAB for no echo)` and a mark for each character typed -- is
/// theirs (systemd 257, `ask_password_tty`). Here, in the library, so that a
/// test of a machine reads the question at its console as the keyring
/// words it, never a copy of its text.
#[must_use]
pub fn question(keyboard: &str, machine: &str) -> String {
    format!(
        "Keyboard layout: {keyboard} (on a serial line, the terminal's). Enter the passphrase \
         of the vault of {machine}:"
    )
}

pub mod configuration;
pub mod credentials;
pub mod decided;
pub mod device_vault;
pub mod early;
pub mod give;
pub mod issue;
pub mod keep;
pub mod networkmanager;
pub mod periods;
pub mod sealed;
pub mod secrets;
pub mod state;
pub mod watch;
pub mod wrapped;
