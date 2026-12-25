// SPDX-License-Identifier: Apache-2.0

//! The kernel's crypto API, `AF_ALG` (`algif_hash`): a digest computed by
//! the kernel. It is the SHA-256 of a program that links the C library
//! alone -- PID 1 (decision 0039) -- and the kernel's is the digest
//! dm-verity holds the system to besides. The hardware test harness, which
//! links OpenSSL (decision 0263, amended 2026-12-23), takes OpenSSL's
//! through atomos-cryptography instead.

use std::io::{self, Read as _, Write as _};
use std::os::fd::OwnedFd;

use super::{AddressFamily, SocketAddrAlg, SocketType};

/// The SHA-256 of `bytes`, as the kernel takes it.
///
/// # Errors
///
/// Whatever the kernel said: no such hash, or a socket it would not make.
pub fn sha256(bytes: &[u8]) -> Result<[u8; 32], io::Error> {
    let mut socket = std::fs::File::from(hasher("sha256")?);
    // One write, told nothing more follows, is hashed whole and finished.
    // Were the kernel to take part of it, the rest would start a hash of
    // its own: a digest that names nothing, never one that names the wrong
    // bytes.
    socket.write_all(bytes)?;
    let mut digest = [0u8; 32];
    socket.read_exact(&mut digest)?;
    Ok(digest)
}

/// A socket of the kernel's crypto API bound to the hash `name`, and the
/// one it accepts to take data on.
fn hasher(name: &str) -> Result<OwnedFd, io::Error> {
    let socket = super::socket(AddressFamily::ALG, SocketType::SEQPACKET, None)?;
    super::bind(&socket, &SocketAddrAlg::new("hash", name)?)?;
    Ok(super::accept(&socket)?)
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
        // the kernel hashes in one step -- in one write.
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
        let refused = hasher("no such hash").expect_err("unknown");
        assert_eq!(refused.raw_os_error(), Some(Errno::NOENT.raw_os_error()));
        let long = hasher(&"x".repeat(64)).expect_err("too long a name");
        assert_eq!(long.raw_os_error(), Some(Errno::NAMETOOLONG.raw_os_error()));
    }
}
