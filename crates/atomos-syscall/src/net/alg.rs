// SPDX-License-Identifier: MIT OR Apache-2.0

//! atomos's own.
//!
//! The kernel's crypto API, `AF_ALG` (`algif_hash`): a digest computed by
//! the kernel. It is the SHA-256 of a program that links the C library
//! alone -- PID 1 (decision 0039) -- and the kernel's is the digest
//! dm-verity holds the system to besides. The hardware test harness, which
//! links OpenSSL (decision 0263, amended 2026-12-23), takes OpenSSL's
//! through atomos-cryptography instead.

use std::os::fd::OwnedFd;

use atomos_syscall_process::Errno;

use super::{AddressFamily, SendFlags, SocketAddrAlg, SocketType};
use crate::io::retry_on_intr;

/// The SHA-256 of `bytes`, as the kernel takes it.
///
/// # Errors
///
/// Whatever the kernel said: no such hash, or a socket it would not make;
/// [`Errno::IO`] where it read back fewer bytes than a digest.
pub fn sha256(bytes: &[u8]) -> Result<[u8; 32], Errno> {
    let socket = hasher("sha256")?;
    // A send told nothing more follows (no `MSG_MORE`) is hashed whole and
    // finished: `hash_sendmsg` takes all it is handed. Were the kernel to
    // take part of it, the rest would start a hash of its own: a digest
    // that names nothing, never one that names the wrong bytes.
    let mut rest = bytes;
    while !rest.is_empty() {
        let sent = retry_on_intr(|| super::sendmsg(&socket, rest, &[], SendFlags::empty()))?;
        rest = rest.get(sent..).unwrap_or_default();
    }
    let mut digest = [0_u8; 32];
    let read = retry_on_intr(|| crate::io::read(&socket, &mut digest))?;
    (read == digest.len()).then_some(digest).ok_or(Errno::IO)
}

/// A socket of the kernel's crypto API bound to the hash `name`, and the
/// one it accepts to take data on.
#[expect(
    clippy::disallowed_methods,
    reason = "AF_ALG's accept: the hash's socket, no listener (decision 0381)"
)]
fn hasher(name: &str) -> Result<OwnedFd, Errno> {
    let socket = super::socket(AddressFamily::ALG, SocketType::SEQPACKET, None)?;
    super::bind(&socket, &SocketAddrAlg::new("hash", name)?)?;
    super::accept(&socket)
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the kernel's SHA-256 held to FIPS 180-2's answers where it is made (CONTRIBUTING.md §13)"
)]
mod tests {
    use atomos_syscall_process::Errno;

    use super::{hasher, sha256};

    #[test]
    fn the_kernel_s_sha256_is_sha256_of_all_it_is_written() {
        // FIPS 180-2's examples: one block, and a million bytes -- more than
        // the kernel hashes in one step -- in one write (FIPS 180-4 prints none).
        assert_eq!(
            sha256(b"abc").expect("hashed"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
        assert_eq!(
            sha256(&vec![b'a'; 1_000_000]).expect("hashed"),
            [
                0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7,
                0x3e, 0x67, 0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc,
                0xc7, 0x11, 0x2c, 0xd0
            ]
        );
        // A hash the kernel has not, refused before anything is sent: the
        // crypto API knows no algorithm of the name (ENOENT).
        assert_eq!(hasher("no such hash").err(), Some(Errno::NOENT));
        assert_eq!(hasher(&"x".repeat(64)).err(), Some(Errno::NAMETOOLONG));
    }
}
