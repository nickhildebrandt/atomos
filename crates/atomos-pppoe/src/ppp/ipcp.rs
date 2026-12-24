// SPDX-License-Identifier: Apache-2.0

//! IPCP's configuration options, named once for both ends (RFC 1332
//! section 3, RFC 1877 section 1): their types.

/// IP-Compression-Protocol (RFC 1332 section 3.2): Van Jacobson's, which
/// neither end of atomos's speaks.
pub const COMPRESSION: u8 = 2;

/// IP-Address (RFC 1332 section 3.3).
pub const ADDRESS: u8 = 3;

/// Primary-DNS-Server-Address (RFC 1877 section 1.1).
pub const PRIMARY_DNS: u8 = 129;

/// Secondary-DNS-Server-Address (RFC 1877 section 1.3).
pub const SECONDARY_DNS: u8 = 131;
