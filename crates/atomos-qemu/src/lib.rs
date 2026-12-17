// SPDX-License-Identifier: Apache-2.0

//! The hypervisor a machine under test runs on: where Debian installs QEMU
//! and its firmware, the [`variables`] that firmware starts with, the
//! [`tpm`] every machine has, and the [`monitor`] it is asked over, QMP.
//!
//! ## Why it is a crate of its own
//!
//! Two sides start a machine on it and they do not know each other:
//! `atomos test`, under the ninth granted exception (§15.9), and the
//! acceptance tests' harness, `atomos-testkit`. The product may not link the
//! harness (§5d rule 3), so what both need is the product's, here, and the
//! harness uses it. It depends on nothing of this project.
//!
//! It starts nothing: the one file that starts QEMU and its TPM for `atomos
//! test` is `atomos-cli`'s, and the harness's driver is the harness's. Both
//! start them by the absolute paths here and never along `PATH`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod monitor;
pub mod tpm;
pub mod variables;

/// QEMU, where Debian's `qemu-system-x86` installs it.
pub const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The firmware built for Secure Boot, read-only: Debian's `ovmf` with no
/// shell, keeping its variables where only its system management mode
/// writes them -- so on QEMU's Q35 machine with that mode, and with its
/// flash secure. It enforces Secure Boot where its variables enrol keys:
/// the store [`variables::enrolled`] writes.
pub const SECURE_FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd";

/// The variables of the firmware as Debian ships them: an empty store,
/// which enrols nothing -- and which no machine starts on: each starts on
/// what [`variables::enrolled`] makes of it (decision 0063).
pub const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";

/// What QEMU is told of every machine's firmware, in `atomos test` and in
/// the harness alike -- the one place either chooses one, so that no
/// machine starts on any other (decision 0063): [`SECURE_FIRMWARE`],
/// read-only, on Q35 with the system management mode it keeps its variables
/// in and its flash secure. Its variables, the store
/// [`variables::enrolled`] wrote, are the caller's second flash.
#[must_use]
pub fn firmware() -> [String; 6] {
    [
        "-machine",
        "q35,smm=on",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-drive",
        &format!("if=pflash,format=raw,unit=0,readonly=on,file={SECURE_FIRMWARE}"),
    ]
    .map(str::to_owned)
}
