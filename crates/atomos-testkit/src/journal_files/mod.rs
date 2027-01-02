// SPDX-License-Identifier: Apache-2.0

//! journald's own files, written by systemd 257.13 for the tests
//! (`data/journal/make-fixtures.sh`) and read by atomos's reader of the
//! format (`atomos_journal::file`) as the shipper of a machine's journal
//! reads them; and `journalctl`, by its path and in its environment, asked
//! as the reader's oracle. journalctl is never run by the product; a test
//! asks it, on the host or on a booted machine.
//!
//! Four of the files were written by a journald that sealed them (Forward
//! Secure Sealing), as systemd's format allows: a file of journald's may
//! carry tags, and its reader reads past them. atomos's machines do not
//! seal with journald (roadmap M4.123).
//!
//! The files changed where a test needs them changed: [`forging`].

pub mod forging;

/// A file journald put away, its entries followed by tags, one field
/// compressed.
pub const ARCHIVED: &[u8] = include_bytes!("../../data/journal/archived.journal");

/// The file journald wrote after it until it stopped: its header says
/// `OFFLINE`.
pub const ACTIVE: &[u8] = include_bytes!("../../data/journal/active.journal");

/// A file put away by a journald started again in the same `/run`, whose
/// header's `seqnum_id` journald overwrote at its first entry with the one
/// it kept.
pub const RESTARTED: &[u8] = include_bytes!("../../data/journal/restarted.journal");

/// A file put away as [`ARCHIVED`] is, by a journald told to write
/// offsets of 64 bits: entries and entry arrays as systemd wrote them
/// before version 252, not compact.
pub const WIDE: &[u8] = include_bytes!("../../data/journal/wide.journal");

/// A file put away by a journald that did not seal: no tags.
pub const UNSEALED: &[u8] = include_bytes!("../../data/journal/unsealed.journal");

/// A file put away as [`UNSEALED`] is, its line the compositor's
/// introduction of a monitor it shows, of a monitor made up.
pub const MONITOR: &[u8] = include_bytes!("../../data/journal/monitor.journal");

/// The program the oracle is, by its path: never one a `PATH` finds.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";

/// The environment it is asked in, and nothing else: the C locale, whose
/// words a test reads, and times in UTC.
pub const ENVIRONMENT: [(&str, &str); 2] = [("LC_ALL", "C"), ("TZ", "UTC")];
