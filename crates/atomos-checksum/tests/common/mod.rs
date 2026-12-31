// SPDX-License-Identifier: MIT OR Apache-2.0

//! The CRC by its definition, which the tests check the tables against.

/// The register after `bytes` by the definition: the reflected long
/// division by `polynomial`, a bit at a time.
pub(crate) fn bitwise(polynomial: u32, register: u32, bytes: &[u8]) -> u32 {
    let mut register = register;
    for byte in bytes {
        register ^= u32::from(*byte);
        for _ in 0..8 {
            register = if register & 1 == 1 {
                (register >> 1) ^ polynomial
            } else {
                register >> 1
            };
        }
    }
    register
}
