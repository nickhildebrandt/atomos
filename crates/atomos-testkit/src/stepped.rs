// SPDX-License-Identifier: Apache-2.0

//! Journal files of two boots as the time service records their clocks
//! (decision 0295): the files the retention of `atomos_time::retention`
//! is held to, in journald's own format, written by systemd-journal-remote
//! from entries given with their stamps (`data/journal/make-stepped.sh`,
//! systemd 257.13) -- the one way to have a boot a year behind, and the
//! steerer's own lines, without a machine whose clock was.
//!
//! Each is put away as journald archives a file: its header says
//! `ARCHIVED`.

/// The microseconds since 1970 [`STEPPED`]'s boot first stamped: the date
/// systemd raised its clock to, its build's (2026-04-13), the clocked QEMU
/// test's first stamp of 2026-12-22.
pub const RAISED: u64 = 1_776_109_086_374_837;

/// The step the time service stepped [`STEPPED`]'s clock by, at 18.2 s of
/// its boot, in nanoseconds: 253 days forward.
pub const STEP: i64 = 21_869_450_160_035_716;

/// The microseconds since 1970 [`STEPPED`]'s step line is stamped at, by
/// the clock as the step set it.
pub const STEPPED_AT: u64 = 1_797_978_554_334_872;

/// The microseconds since 1970 [`SET`]'s oldest entry is stamped at,
/// half a second into its boot on 2026-12-01.
pub const SET_AT: u64 = 1_796_083_200_500_000;

/// A boot whose clock the time service found right and told synchronised:
/// a kernel line, the steerer's record of the clock's status,
/// synchronised (`clock-status-set`), a line of another unit.
pub const SET: &[u8] = include_bytes!("../data/journal/set.journal");

/// A boot whose clock started at [`RAISED`] and which the time service
/// stepped by [`STEP`]: a kernel line and a unit's line stamped before the
/// step, another unit's entry of the step's message saying a step back
/// that never was, and two more of it under the steerer's unit that are
/// none of its own -- root's, by its own number, and one by a stream, not
/// the way the steerer says its records --, the steerer's records of its
/// step and the clock's status, a refusal of the steerer's that records
/// nothing, an entry of the steerer's of the step's message without the
/// field of its step, which records nothing either, and a line after them.
/// The steerer's records come by journald's native protocol from its
/// account, numbered 469 (decision 0295).
pub const STEPPED: &[u8] = include_bytes!("../data/journal/stepped.journal");

/// [`STEPPED`]'s boot's first two entries alone, stamped before its step,
/// in a file of their own: the step's record is in another, as where
/// journald archived the boot's beginning in memory and wrote the rest to
/// the pool.
pub const EARLY: &[u8] = include_bytes!("../data/journal/early.journal");

/// The microseconds since 1970 [`MIXED`]'s last entry is stamped at: 20 s
/// into the set boot of 2026-12-15.
pub const MIXED_NEWEST: u64 = 1_797_292_820_000_000;

/// A boot nothing set the clock of (2025-12-22, its clock said
/// unsynchronised), and a boot the time service set after it (2026-12-15),
/// written on into the same file as journald writes a new boot into the
/// file the last one left.
pub const MIXED: &[u8] = include_bytes!("../data/journal/mixed.journal");
