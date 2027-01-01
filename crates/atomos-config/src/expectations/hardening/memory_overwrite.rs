// SPDX-License-Identifier: Apache-2.0

//! The TCG Memory Overwrite Request on every machine (roadmap M4.332;
//! decision 0250): the firmware is asked to overwrite all memory before the
//! start that follows a reset, so that what a machine held in memory -- its
//! keys among it -- cannot be read by a start of another system on it (TCG
//! PC Client Platform Reset Attack Mitigation 1.2, section 2's attacker,
//! who resets a machine they cannot log in to). The kernel sets the request
//! at every start where the firmware keeps it
//! (`CONFIG_RESET_ATTACK_MITIGATION`, built into every kernel atomos builds
//! or takes), `0x01`, with `DisableAutoDetect` clear, which lets a firmware
//! leave memory as it is after a stop it finds orderly (section 3.3);
//! atomos-init writes `0x11` over it once at every start, before systemd,
//! both bits set (decision 0250); nothing of atomos clears it, so it is set
//! for as long as the machine runs.
//!
//! Asked of the running machine by the test daemon itself
//! (`memory-overwrite-requested`): the request's byte in efivarfs, its bit
//! 0, `ClearMemory`, and its bit 4, `DisableAutoDetect`, both set. A
//! firmware that keeps no request -- which the
//! specification asks every firmware to make (section 4.1.3) -- makes the
//! claim the firmware's own question, `elsewhere`, never failed, naming the
//! firmware: there is nothing atomos could set, and a firmware with a TPM
//! that finds no request is to overwrite memory at every start (section 3.1
//! item 3). Shown able to fail elsewhere, never broken on a running machine: the
//! request's efivarfs file is immutable, as efivarfs makes every variable
//! it does not know, and its one writer, atomos-init, lays the flag again
//! after its write and is gone once systemd runs; the image carries no
//! other program that lifts the flag -- no `chattr` -- nor a writer of the
//! variable: atomos clears the request at no stop, a departure from section
//! 4.1.3 that decision 0250 records. The test daemon's own tests show a
//! request cleared, one with `DisableAutoDetect` clear as the kernel's
//! `0x01`, or one of another size failing the claim.

use super::super::{Breaker, Check, Expectation, Level, Origin, Why};

/// The request set on the running machine.
pub(super) fn memory_overwrite_requested() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "the request's efivarfs file is immutable, its one writer atomos-init lays the flag \
             again and is gone once systemd runs, and the image carries no other program that \
             lifts the flag nor a writer of the variable; the test daemon's tests show a request \
             cleared, one as the kernel set it, or one of another size failing the claim",
        ),
        id: "hardening:memory_overwrite_requested".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::MemoryOverwriteRequested,
    }
}
