// SPDX-License-Identifier: Apache-2.0

//! `FlateDecode`'s data (ISO 32000-2 section 7.4.4): zlib's format, by the
//! workspace's one encoder (`atomos-archive-encoder`), at zlib's default
//! level, which the scanner's writer used before this one.

use std::io::{self, Write as _};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Zlib;

/// zlib's default level: its balance of size against time.
const LEVEL: u32 = 6;

/// `bytes` compressed as `FlateDecode` reads them.
///
/// # Errors
///
/// What zlib answers where it cannot compress.
pub(crate) fn deflated(bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    let mut encoder = Encoder::new(
        Encoding::Zlib(Zlib(LEVEL)),
        Vec::with_capacity(bytes.len() / 2),
    )?;
    encoder.write_all(bytes)?;
    encoder.finish()
}
