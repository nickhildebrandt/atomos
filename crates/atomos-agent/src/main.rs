// SPDX-License-Identifier: Apache-2.0

//! The runtime Unix socket.
//!
//! Through it, the networks, `WireGuard` profiles and access a running system
//! holds can be read and written. Write access is the point: without it,
//! adding a VPN peer would mean rebuilding the image, which for a VPN is not a
//! workflow anybody would accept.
//!
//! A **Unix socket, never TCP**, guarded by file permissions and a named
//! group. A management interface will later speak to it; that interface is
//! explicitly not part of atomos.
//!
//! This is the thirteenth crate, and it exists because the responsibility is
//! genuinely new. Folding it into `atomos-vault` would have put a writer of
//! network configuration behind a name nobody would think to audit for it —
//! see `Q-015`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() {
    eprintln!("atomos-agent: not implemented yet");
    std::process::exit(1);
}
