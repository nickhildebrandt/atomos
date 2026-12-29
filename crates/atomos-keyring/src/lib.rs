// SPDX-License-Identifier: Apache-2.0

//! What the keyring answers once its vault is open, apart from the program that
//! opens it: NetworkManager's secrets (decision 0032) and the table that says
//! which they are; the device vault, what it keeps there, and what
//! it gives the units systemd starts (decision 0033) and the table that says
//! which; the internal CA's intermediate it issues, and the watch over when it
//! and its root end (Q-201); before any of it, the early key that opens
//! the datasets the vault itself needs first (Q-399); and the vault's
//! passphrase as the TPM keeps it, opened before the keyring starts and left
//! to be sealed again (decision 0258); and its configuration, which says the
//! periods it issues and watches by (Q-266).
//!
//! A library beside the program so that a test can put the keyring on a bus of
//! its own, with a NetworkManager of its own, and ask it: the program's paths
//! are the image's, and only a file under `tests/` may start the bus (§3).
//! The program is `main.rs`.

#![forbid(unsafe_code)]

use atomos_journal::entry::{Deferred, Entry};
use atomos_journal::{Journal, Named, Priority, Process};

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const VAULT: &str = "/usr/lib/atomos/vault";

/// Where the kernel shows the processes, the control group of each among
/// them: which unit of the system's manager asks the keyring is read there,
/// by the pidfd of the process that asks (`atomos-peer`, decision 0216).
pub const PROCESSES: &str = "/proc";

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them. The program's own test
/// holds it to them, and the keyring module's oracle asks Debian which
/// package carries each.
pub const LINKED: [&str; 4] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libssl.so.3",
];

/// What begins every line the keyring says: its name, as journald's
/// console and a person reading a stream see it.
pub(crate) const SAID_BY: &str = "atomos-keyring: ";

pub mod configuration;
pub mod credentials;
pub mod device_vault;
pub mod early;
pub mod give;
pub mod issue;
pub mod keep;
pub mod networkmanager;
pub mod periods;
pub mod sealed;
pub mod secrets;
pub mod watch;

/// The keyring's journal: the process's (decision 0256), each entry begun
/// with the keyring's name, `atomos-keyring: ` -- the one place the keyring writes
/// a line (§5d rule 27), which [`say()`], [`audit`] and [`said`] write
/// through, and which a part that is handed a journal is handed.
#[must_use]
pub const fn journal() -> Named<Process> {
    Named {
        name: SAID_BY,
        journal: Process,
    }
}

/// Says `text` to the journal at `priority`, through the keyring's journal
/// ([`journal()`]), from the line that calls it.
#[track_caller]
pub fn say(priority: Priority, text: impl std::fmt::Display) {
    journal().say(priority, &text.to_string());
}

/// Says `line`, made earlier and kept, through the keyring's journal
/// ([`journal()`]), from the line that made it.
pub fn said(line: &Deferred) {
    journal().record(&line.entry());
}

/// Says `record` at info as an audit record (decision 0256 §3), from the
/// line that calls it: a credential given or kept, said whole however many
/// a unit asks for, never left out for its number.
#[track_caller]
pub fn audit(record: impl std::fmt::Display) {
    journal().record(&Entry::new(Priority::Info, &record.to_string()).audited());
}

/// Says at the keyring's start which periods it keeps (Q-266): the
/// catalogue's `keyring-periods`, from the line that calls it
/// ([`periods::Periods::said`]).
#[track_caller]
pub fn say_periods(periods: periods::Periods) {
    periods.said(atomos_journal::record);
}

/// [`say()`], the words written as `format!` takes them:
/// `say!(Priority::Info, "{entry} is kept")`.
#[macro_export]
macro_rules! say {
    ($priority:expr, $($words:tt)+) => {
        $crate::say($priority, ::std::format_args!($($words)+))
    };
}
