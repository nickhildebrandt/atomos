// SPDX-License-Identifier: Apache-2.0

//! The numbers of PKWARE's APPNOTE.TXT 6.3.10 a ZIP archive is made of:
//! its records' signatures and lengths, the flags of an entry, and the
//! extra fields' tags. The one statement of them, which this crate's
//! writer and `atomos-archive-read`'s reader both go by.

/// The end of central directory record's signature (APPNOTE 4.3.16).
pub const END: u32 = 0x0605_4b50;
/// ZIP64's end of central directory record's (4.3.14).
pub const END64: u32 = 0x0606_4b50;
/// ZIP64's locator's (4.3.15).
pub const LOCATOR64: u32 = 0x0706_4b50;
/// A central directory record's (4.3.12).
pub const CENTRAL: u32 = 0x0201_4b50;
/// A local header's (4.3.7).
pub const LOCAL: u32 = 0x0403_4b50;
/// A data descriptor's, which a writer may leave out (4.3.9.3).
pub const DESCRIPTOR: u32 = 0x0807_4b50;

/// How long an end record is before its comment.
pub const END_RECORD: u64 = 22;
/// How long a local header is before its name and its extra field.
pub const LOCAL_HEADER: u64 = 30;
/// How long a central directory record is before its name.
pub const CENTRAL_RECORD: u64 = 46;

/// The flag of an encrypted entry (4.4.4, bit 0).
pub const ENCRYPTED: u16 = 1;
/// The flag of an entry whose CRC-32 and sizes follow its data (bit 3).
pub const DESCRIBED: u16 = 1 << 3;
/// The flag of PKWARE's strong encryption (bit 6).
pub const STRONG: u16 = 1 << 6;
/// The flag of a name in UTF-8 (bit 11).
pub const UTF8: u16 = 1 << 11;
/// The flag of a central directory whose local headers are masked (bit
/// 13).
pub const MASKED: u16 = 1 << 13;

/// ZIP64's extra field (4.5.3).
pub const ZIP64: u16 = 0x0001;
/// Info-ZIP's extended timestamp (4.6.1's list).
pub const TIMESTAMP: u16 = 0x5455;
/// Info-ZIP's Unicode Path field (4.6.9).
pub const UNICODE_PATH: u16 = 0x7075;
/// WinZip's AES field.
pub const AES: u16 = 0x9901;

/// The value a field holds where ZIP64's extra field holds the number.
pub const MAXED: u32 = u32::MAX;
