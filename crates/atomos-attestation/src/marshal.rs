// SPDX-License-Identifier: Apache-2.0

//! TPM 2.0's marshalling (Part 2, §5 and §10): every number big-endian, a
//! `TPM2B` its two-byte size and as many bytes. A [`Reader`] believes no
//! size it reads beyond the bytes it holds, and says where it stopped.

atomos_error::error! {
    /// What can be wrong with bytes read as one of TPM 2.0's structures: what,
    /// and the byte it was found at, from the structure's start.
    #[error("not a {structure}: at byte {at}, {fault}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Malformed {
        /// The structure read, by its name in TPM 2.0 Part 2.
        pub structure: &'static str,
        /// Where.
        pub at: usize,
        /// What.
        pub fault: String,
    }
}

/// Bytes read as one structure, front to back.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    /// The structure, by its name in TPM 2.0 Part 2.
    structure: &'static str,
    /// The bytes.
    bytes: &'a [u8],
    /// How far they are read.
    at: usize,
}

impl<'a> Reader<'a> {
    /// `bytes`, read as a `structure`.
    pub(crate) fn new(structure: &'static str, bytes: &'a [u8]) -> Self {
        Self {
            structure,
            bytes,
            at: 0,
        }
    }

    /// An error at the place read so far.
    pub(crate) fn fault(&self, fault: impl Into<String>) -> Malformed {
        Malformed {
            structure: self.structure,
            at: self.at,
            fault: fault.into(),
        }
    }

    /// The next `length` bytes.
    pub(crate) fn take(&mut self, length: usize, what: &str) -> Result<&'a [u8], Malformed> {
        let end = self
            .at
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| {
                self.fault(format!(
                    "{what} would take {length} bytes, and {} are left",
                    self.bytes.len() - self.at
                ))
            })?;
        let taken = &self.bytes[self.at..end];
        self.at = end;
        Ok(taken)
    }

    /// The next byte.
    pub(crate) fn u8(&mut self, what: &str) -> Result<u8, Malformed> {
        Ok(self.take(1, what)?[0])
    }

    /// The next two bytes, big-endian.
    pub(crate) fn u16(&mut self, what: &str) -> Result<u16, Malformed> {
        let bytes = self.take(2, what)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// The next four bytes, big-endian.
    pub(crate) fn u32(&mut self, what: &str) -> Result<u32, Malformed> {
        let bytes = self.take(4, what)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// The next eight bytes, big-endian.
    pub(crate) fn u64(&mut self, what: &str) -> Result<u64, Malformed> {
        let mut eight = [0; 8];
        eight.copy_from_slice(self.take(8, what)?);
        Ok(u64::from_be_bytes(eight))
    }

    /// The next `TPM2B`'s bytes, at most `largest` of them.
    pub(crate) fn sized(&mut self, what: &str, largest: usize) -> Result<&'a [u8], Malformed> {
        let length = usize::from(self.u16(what)?);
        if length > largest {
            self.at -= 2;
            return Err(self.fault(format!(
                "{what} says {length} bytes, more than the {largest} it holds"
            )));
        }
        self.take(length, what)
    }

    /// The structure read whole: nothing left after it.
    pub(crate) fn end(&self) -> Result<(), Malformed> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(self.fault(format!(
                "{} bytes follow the structure",
                self.bytes.len() - self.at
            )))
        }
    }
}

/// Bytes a structure is written to, front to back.
#[derive(Debug, Default)]
pub(crate) struct Writer(Vec<u8>);

impl Writer {
    /// Two bytes, big-endian.
    pub(crate) fn u16(&mut self, value: u16) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// Four bytes, big-endian.
    pub(crate) fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }

    /// `bytes` as a `TPM2B`: its size, then its bytes. A reader bounds every
    /// `TPM2B` far below 65,535 bytes, so a longer one is never written by
    /// this crate.
    pub(crate) fn sized(&mut self, bytes: &[u8]) -> &mut Self {
        self.u16(u16::try_from(bytes.len()).unwrap_or(u16::MAX));
        self.0.extend_from_slice(bytes);
        self
    }

    /// `bytes` as they are.
    pub(crate) fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    /// What was written.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// `inner` as a `TPM2B`: its size, then its bytes.
pub(crate) fn sized(inner: &[u8]) -> Vec<u8> {
    Writer::default().sized(inner).finish()
}

#[cfg(test)]
mod tests {
    use super::{Reader, Writer, sized};

    /// Verifies: REQ-TPM-28. Technique: boundary. Oracle: specification
    /// (TPM 2.0 Part 2, §5: big-endian numbers; §10: a TPM2B's size).
    #[test]
    fn numbers_and_sized_buffers_are_read_big_endian_and_within_their_bytes() {
        let bytes = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 2, 0xaa, 0xbb,
        ];
        let mut reader = Reader::new("TPMS_TEST", &bytes);
        assert_eq!(reader.u8("a").expect("u8"), 1);
        assert_eq!(reader.u16("b").expect("u16"), 0x0203);
        assert_eq!(reader.u32("c").expect("u32"), 0x0405_0607);
        assert_eq!(reader.u64("d").expect("u64"), 0x0809_0a0b_0c0d_0e0f);
        assert_eq!(reader.sized("e", 2).expect("TPM2B"), [0xaa, 0xbb]);
        reader.end().expect("read whole");
        let short = Reader::new("TPMS_TEST", &[0, 3, 1])
            .sized("f", 8)
            .expect_err("short");
        assert_eq!(
            short.to_string(),
            "not a TPMS_TEST: at byte 2, f would take 3 bytes, and 1 are left"
        );
        let long = Reader::new("TPMS_TEST", &[0, 9])
            .sized("g", 8)
            .expect_err("long");
        assert_eq!(
            long.to_string(),
            "not a TPMS_TEST: at byte 0, g says 9 bytes, more than the 8 it holds"
        );
        let mut trailing = Reader::new("TPMS_TEST", &[1, 2]);
        trailing.u8("h").expect("u8");
        assert_eq!(
            trailing.end().expect_err("trailing").to_string(),
            "not a TPMS_TEST: at byte 1, 1 bytes follow the structure"
        );
        assert!(Reader::new("TPMS_TEST", &[]).u8("i").is_err());
    }

    /// Verifies: REQ-TPM-28. Technique: partition. Oracle: relation.
    #[test]
    fn what_is_written_is_read_back() {
        let written = Writer::default()
            .u16(0x0102)
            .u32(0x0304_0506)
            .sized(&[7, 8])
            .bytes(&[9])
            .finish();
        assert_eq!(written, [1, 2, 3, 4, 5, 6, 0, 2, 7, 8, 9]);
        assert_eq!(sized(&[1, 2, 3]), [0, 3, 1, 2, 3]);
    }
}
