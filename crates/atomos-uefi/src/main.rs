// SPDX-License-Identifier: Apache-2.0

//! `atomos-stub`, the program the firmware starts as a UKI: atomos's own
//! UEFI stub (roadmap M4.352), built for `x86_64-unknown-uefi` alone
//! (CONTRIBUTING §2, "The firmware's target"). Its entry is the binding's,
//! `EFI_IMAGE_ENTRY_POINT` in `atomos_uefi`'s `raw` module, and its whole
//! decision `atomos-stub`'s; this root holds neither, and no `unsafe`.
//!
//! Built for the build host -- as every program of the workspace is, by
//! its checks -- it is no stub: nothing on a running system starts it,
//! and started there it fails at once, exit status 2, doing nothing.

#![forbid(unsafe_code)]
#![cfg_attr(target_os = "uefi", no_std, no_main)]

#[cfg(target_os = "uefi")]
use atomos_uefi as _;

/// Off the firmware: fails, doing nothing.
#[cfg(not(target_os = "uefi"))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    /// Requirement: the program built for the build host fails at once,
    /// doing nothing. Technique: scenario. Oracle: the root's documentation
    /// -- exit status 2.
    #[test]
    fn off_the_firmware_the_program_fails_doing_nothing() {
        assert_eq!(super::main(), std::process::ExitCode::from(2));
    }
}
