// SPDX-License-Identifier: Apache-2.0

//! Whether the clock is synchronised, as the kernel says it: what
//! `atomos-time wait` waits for before `time-sync.target` is reached, in
//! place of `chronyc waitsync`.
//!
//! The kernel's word is the standard signal -- `STA_UNSYNC` clear, and a
//! maximum error under a bound -- which `timedatectl` and
//! `systemd-time-wait-sync` read too. In atomos only the steerer sets it
//! ([`crate::steering`]), and only for a clock set from sources that met
//! the quorum, or from the hypervisor's clock. The bound and the rule are
//! written once below both the time service and the updater, which asks it
//! too (§5d rule 28): [`atomos_syscall::time::synchronised`].

/// The exit status of an `atomos-time wait` whose time ran out with the
/// clock not yet synchronised: its own, apart from 1 -- the kernel would
/// not say how the clock stands, a failure -- and 2, the usage, so that the
/// waiter's unit counts this one alone as no failure of its own
/// (`SuccessExitStatus=3`).
pub const NOT_YET: u8 = 3;
