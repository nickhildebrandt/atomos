// SPDX-License-Identifier: Apache-2.0

//! The signers' one protocol, and everything a caller and the build need
//! of it without the TPM (roadmap M4.69, decision 0065 as amended
//! 2026-12-23): the requests and answers on its socket ([`protocol`]), the
//! messages it signs, which it builds itself ([`message`]), who may ask it
//! for what ([`admission`]), a caller's side ([`client`]), and a build's
//! one connection to the signer that holds the keys it never holds
//! ([`session`]; roadmap M15.155, decision 0056 as amended 2026-12-30).
//!
//! The signer itself -- the one program that opens the TPM for keys held
//! there, so that no networked process opens `/dev/tpmrm0` -- is
//! `atomos-device-signer`, which links the TPM's stack; a caller and the
//! build link none of it.

#![forbid(unsafe_code)]

pub mod admission;
pub mod client;
pub mod message;
pub mod protocol;
pub mod session;
pub mod tls;

/// Where the signer listens: its socket, systemd's
/// (`atomos-device-signer.socket`).
pub const SOCKET: &str = "/run/atomos-signer/socket";

/// The signer's program.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-device-signer";

/// The user the signer runs as, in the TPM's group.
pub const USER: &str = "atomos-signer";

/// The environment variable the signer finds the boot's identifier in, as
/// systemd says it (`%b`, its unit's `Environment=`): where the kernel says
/// it, `/proc/sys/kernel/random/boot_id`, is hidden from the signer by
/// `ProcSubset=pid`.
pub const BOOT: &str = "ATOMOS_BOOT";
