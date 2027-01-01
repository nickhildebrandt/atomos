// SPDX-License-Identifier: Apache-2.0

//! Netlink's attributes (`struct nlattr`, netlink(7)), read and written for
//! the families whose messages are atomos's own -- the generic controller,
//! ethtool, nl80211 and `nf_tables` (decision 0312, point 5; the record of
//! this block), and read for the sockets' diagnostics (point 4, amended
//! 2026-12-29), whose messages write theirs in place: a type, a length that counts the header's four bytes, the
//! value, and padding to the next multiple of four.
//!
//! **Read whole or refused.** An attribute whose length is less than its
//! header or reaches past what holds it, a value of the wrong size for its
//! type, a string without its NUL or in no UTF-8 is [`Malformed`]: a value
//! passed over would read as one not said. Trailing bytes of fewer than an
//! attribute's header are padding, as the kernel's `nla_for_each_attr`
//! reads them.

use std::collections::BTreeMap;

use atomos_secret::Zeroize;

/// `NLA_F_NESTED`: the attribute holds attributes.
pub const NESTED: u16 = 0x8000;

/// `NLA_F_NET_BYTEORDER`: the attribute's value is in network byte order.
pub const NETWORK_ORDER: u16 = 0x4000;

/// The type of an attribute, its two flags masked off (`NLA_TYPE_MASK`).
const TYPE: u16 = !(NESTED | NETWORK_ORDER);

/// The size of an attribute's header: its length and its type.
const HEADER: usize = 4;

atomos_error::error! {
    /// Bytes that are no attributes of the kind they were read as. The
    /// decoder's bytes are never quoted (CONTRIBUTING §6).
    #[error("netlink attributes that cannot be read as their family says them")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed;
}

/// One attribute, as read: its type without its flags, and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// Its type, `NLA_F_NESTED` and `NLA_F_NET_BYTEORDER` masked off.
    pub kind: u16,
    /// Its value, its padding not counted.
    pub value: &'a [u8],
}

/// Every attribute of `bytes`, in order.
///
/// # Errors
///
/// [`Malformed`] for an attribute whose length is less than its header or
/// reaches past `bytes`.
pub fn read(bytes: &[u8]) -> Result<Vec<Attribute<'_>>, Malformed> {
    let mut attributes = Vec::new();
    let mut rest = bytes;
    while rest.len() >= HEADER {
        let length = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        let kind = u16::from_ne_bytes([rest[2], rest[3]]) & TYPE;
        if length < HEADER || length > rest.len() {
            return Err(Malformed);
        }
        attributes.push(Attribute {
            kind,
            value: &rest[HEADER..length],
        });
        rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(attributes)
}

/// The attributes of `bytes` by their type: the last of a type where the
/// kernel says one twice, as its `nla_parse` keeps it.
///
/// # Errors
///
/// What [`read`] fails with.
pub fn by_kind(bytes: &[u8]) -> Result<BTreeMap<u16, &[u8]>, Malformed> {
    Ok(read(bytes)?
        .into_iter()
        .map(|attribute| (attribute.kind, attribute.value))
        .collect())
}

impl Attribute<'_> {
    /// Its value as one byte.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value of another size.
    pub fn u8(&self) -> Result<u8, Malformed> {
        u8_of(self.value)
    }

    /// Its value as a 16-bit number in the host's order.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value of another size.
    pub fn u16(&self) -> Result<u16, Malformed> {
        u16_of(self.value)
    }

    /// Its value as a 32-bit number in the host's order.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value of another size.
    pub fn u32(&self) -> Result<u32, Malformed> {
        u32_of(self.value)
    }

    /// Its value as a string, its NUL taken off.
    ///
    /// # Errors
    ///
    /// [`Malformed`] for a value without its NUL, or in no UTF-8.
    pub fn string(&self) -> Result<String, Malformed> {
        string_of(self.value)
    }
}

/// `value` as one byte.
///
/// # Errors
///
/// [`Malformed`] for a value of another size.
pub fn u8_of(value: &[u8]) -> Result<u8, Malformed> {
    let [byte] = value else {
        return Err(Malformed);
    };
    Ok(*byte)
}

/// `value` as a 16-bit number in the host's order.
///
/// # Errors
///
/// [`Malformed`] for a value of another size.
pub fn u16_of(value: &[u8]) -> Result<u16, Malformed> {
    Ok(u16::from_ne_bytes(value.try_into().map_err(|_| Malformed)?))
}

/// `value` as a 32-bit number in the host's order.
///
/// # Errors
///
/// [`Malformed`] for a value of another size.
pub fn u32_of(value: &[u8]) -> Result<u32, Malformed> {
    Ok(u32::from_ne_bytes(value.try_into().map_err(|_| Malformed)?))
}

/// `value` as a 32-bit number in network byte order, as `nf_tables` says its
/// numbers.
///
/// # Errors
///
/// [`Malformed`] for a value of another size.
pub fn u32_network(value: &[u8]) -> Result<u32, Malformed> {
    Ok(u32::from_be_bytes(value.try_into().map_err(|_| Malformed)?))
}

/// `value` as a 64-bit number in network byte order.
///
/// # Errors
///
/// [`Malformed`] for a value of another size.
pub fn u64_network(value: &[u8]) -> Result<u64, Malformed> {
    Ok(u64::from_be_bytes(value.try_into().map_err(|_| Malformed)?))
}

/// `value` as a string, its NUL -- the last byte, and the only one -- taken
/// off.
///
/// # Errors
///
/// [`Malformed`] for a value without its NUL, with another before it, or
/// in no UTF-8.
pub fn string_of(value: &[u8]) -> Result<String, Malformed> {
    let Some((0, text)) = value.split_last() else {
        return Err(Malformed);
    };
    if text.contains(&0) {
        return Err(Malformed);
    }
    String::from_utf8(text.to_vec()).map_err(|_| Malformed)
}

atomos_error::error! {
    /// A value longer than an attribute's length can say: 64 KiB less its
    /// header.
    #[error("a netlink attribute longer than its length can say")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Overlong;
}

/// Attributes written one after another, each padded to four bytes.
///
/// **Wiped as it grows and when it goes**: a request may carry a secret --
/// a WireGuard device's private key, a peer's preshared key --, so the
/// writer never leaves a copy behind: where its buffer has no room it
/// moves to a larger one and wipes the one it leaves, and its buffer is
/// wiped when it is dropped. Its `Debug` says how much it holds, never
/// what.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Writer {
    bytes: Vec<u8>,
    overlong: bool,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Writer")
            .field("length", &self.bytes.len())
            .field("overlong", &self.overlong)
            .finish()
    }
}

impl Writer {
    /// A writer that has written nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// What was written.
    ///
    /// # Errors
    ///
    /// [`Overlong`] where a value was longer than an attribute's length can
    /// say: what was written is no request, as a length cut short would
    /// frame the rest of the value as further attributes.
    pub fn bytes(mut self) -> Result<Vec<u8>, Overlong> {
        if self.overlong {
            return Err(Overlong);
        }
        Ok(std::mem::take(&mut self.bytes))
    }

    /// Room for `more` bytes: where the buffer has none, a buffer of twice
    /// the size or more, the bytes written moved into it and the one left
    /// wiped, as growing in place would free it unwiped.
    fn room(&mut self, more: usize) {
        let needed = self.bytes.len() + more;
        if needed <= self.bytes.capacity() {
            return;
        }
        let mut grown = Vec::with_capacity(needed.max(self.bytes.capacity() * 2).max(64));
        grown.extend_from_slice(&self.bytes);
        self.bytes.zeroize();
        self.bytes = grown;
    }

    /// An attribute of `kind` -- its flags among its bits -- holding `value`.
    pub fn put(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        let Ok(length) = u16::try_from(HEADER + value.len()) else {
            self.overlong = true;
            return self;
        };
        self.room(usize::from(length).next_multiple_of(4));
        self.bytes.extend_from_slice(&length.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes.resize(self.bytes.len().next_multiple_of(4), 0);
        self
    }

    /// An attribute that says by being there (`NLA_FLAG`).
    pub fn flag(&mut self, kind: u16) -> &mut Self {
        self.put(kind, &[])
    }

    /// An attribute of one byte.
    pub fn u8(&mut self, kind: u16, value: u8) -> &mut Self {
        self.put(kind, &[value])
    }

    /// An attribute of a 32-bit number in the host's order.
    pub fn u32(&mut self, kind: u16, value: u32) -> &mut Self {
        self.put(kind, &value.to_ne_bytes())
    }

    /// An attribute of a 32-bit number in network byte order.
    pub fn u32_network(&mut self, kind: u16, value: u32) -> &mut Self {
        self.put(kind | NETWORK_ORDER, &value.to_be_bytes())
    }

    /// An attribute of a string, with its NUL.
    pub fn string(&mut self, kind: u16, value: &str) -> &mut Self {
        let mut bytes = value.as_bytes().to_vec();
        bytes.push(0);
        self.put(kind, &bytes)
    }

    /// An attribute that holds the attributes `inner` writes, flagged as
    /// nested (`NLA_F_NESTED`), as the strict policies of generic families
    /// ask.
    pub fn nest(&mut self, kind: u16, inner: impl FnOnce(&mut Self)) -> &mut Self {
        let mut nested = Self::new();
        inner(&mut nested);
        self.overlong |= nested.overlong;
        self.put(kind | NESTED, &nested.bytes)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Attribute, Malformed, Overlong, Writer, by_kind, read, string_of, u8_of, u16_of, u32_of,
    };
    use super::{u32_network, u64_network};

    /// Verifies: REQ-NETLINK-20. Technique: partition. Oracle: specification.
    /// netlink(7)'s `nlattr`: a length counting the header, the type with
    /// its flags, the value padded to four bytes.
    #[test]
    fn an_attribute_is_written_as_netlink_frames_it() {
        let mut writer = Writer::new();
        writer.u8(1, 7).string(2, "lo").flag(3).u32_network(4, 1);
        writer.nest(5, |inner| {
            inner.u32(1, 2);
        });
        let bytes = writer.bytes().expect("written");
        assert_eq!(
            bytes,
            [
                &[5, 0, 1, 0, 7, 0, 0, 0][..],
                &[7, 0, 2, 0, b'l', b'o', 0, 0],
                &[4, 0, 3, 0],
                &[8, 0, 4, 0x40, 0, 0, 0, 1],
                &[12, 0, 5, 0x80, 8, 0, 1, 0, 2, 0, 0, 0],
            ]
            .concat()
        );
        let read = read(&bytes).expect("read back");
        assert_eq!(
            read.iter().map(|found| found.kind).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5],
            "the flags masked off"
        );
        assert_eq!(read[0].u8(), Ok(7));
        assert_eq!(read[1].string().as_deref(), Ok("lo"));
        assert_eq!(read[2].value, &[] as &[u8]);
        assert_eq!(u32_network(read[3].value), Ok(1));
        let inner = super::read(read[4].value).expect("nested");
        assert_eq!(inner[0].u32(), Ok(2));
    }

    /// Verifies: REQ-NETLINK-20. Technique: boundary. Oracle: specification.
    #[test]
    fn an_attribute_that_overruns_or_is_shorter_than_its_header_is_malformed() {
        // A length of three, less than the header.
        assert_eq!(read(&[3, 0, 1, 0]), Err(Malformed));
        // A length past the bytes.
        assert_eq!(read(&[9, 0, 1, 0, 1, 2, 3, 4]), Err(Malformed));
        // Fewer bytes than a header at the end are padding.
        assert_eq!(read(&[4, 0, 1, 0, 0, 0]).map(|found| found.len()), Ok(1));
        assert_eq!(read(&[]), Ok(Vec::new()));
        // An attribute whose padding the bytes end before.
        assert_eq!(
            read(&[5, 0, 1, 0, 9]).map(|found| found[0].value.len()),
            Ok(1)
        );
    }

    /// Verifies: REQ-NETLINK-20. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_of_the_wrong_size_or_a_string_without_its_nul_is_malformed() {
        assert_eq!(u8_of(&[]), Err(Malformed));
        assert_eq!(u8_of(&[1, 2]), Err(Malformed));
        assert_eq!(u16_of(&[1]), Err(Malformed));
        assert_eq!(u16_of(&[1, 0]), Ok(1));
        assert_eq!(u32_of(&[1, 0, 0]), Err(Malformed));
        assert_eq!(u32_network(&[0, 0, 1, 0]), Ok(256));
        assert_eq!(u64_network(&[0, 0, 0, 0, 0, 0, 0, 9]), Ok(9));
        assert_eq!(u64_network(&[9]), Err(Malformed));
        assert_eq!(string_of(b"lo"), Err(Malformed), "no NUL");
        assert_eq!(string_of(b""), Err(Malformed), "nothing");
        assert_eq!(string_of(b"l\0o\0"), Err(Malformed), "a NUL inside");
        assert_eq!(string_of(&[0xff, 0]), Err(Malformed), "no UTF-8");
        assert_eq!(string_of(b"\0").as_deref(), Ok(""));
        assert_eq!(
            Malformed.to_string(),
            "netlink attributes that cannot be read as their family says them"
        );
    }

    /// Verifies: REQ-NETLINK-20. Technique: partition. Oracle: specification.
    /// The last of a type said twice is the one kept, as `nla_parse` keeps
    /// it.
    #[test]
    fn the_last_attribute_of_a_type_is_the_one_kept() {
        let mut writer = Writer::new();
        writer.u8(1, 1).u8(2, 2).u8(1, 3);
        let bytes = writer.bytes().expect("written");
        let kept = by_kind(&bytes).expect("read");
        assert_eq!(kept.get(&1), Some(&&[3][..]));
        assert_eq!(kept.len(), 2);
        assert_eq!(by_kind(&[3, 0, 1, 0]), Err(Malformed));
    }

    /// Verifies: REQ-NETLINK-20. Technique: boundary. Oracle: specification.
    /// A value no length can say makes what was written no request, also
    /// where it is nested; the longest a length says is written whole.
    #[test]
    fn a_value_too_long_for_an_attribute_makes_no_request() {
        let mut writer = Writer::new();
        writer.put(1, &vec![7; 65_531]);
        assert_eq!(writer.bytes().map(|bytes| bytes.len()), Ok(65_536));
        let mut writer = Writer::new();
        writer.u8(2, 1).put(1, &vec![7; 65_532]);
        assert_eq!(writer.bytes(), Err(Overlong));
        let mut writer = Writer::new();
        writer.nest(3, |inner| {
            inner.put(1, &vec![7; 70_000]);
        });
        assert_eq!(writer.bytes(), Err(Overlong));
        assert_eq!(
            Overlong.to_string(),
            "a netlink attribute longer than its length can say"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-NETLINK-20. Technique: property. Oracle: relation.
        /// Property: what the writer writes, the reader reads back, each
        /// attribute's type and value, in order.
        #[test]
        fn attributes_written_are_read_back(
            written in proptest::collection::vec(
                (1_u16..0x3fff, proptest::collection::vec(any::<u8>(), 0..40)),
                0..12,
            ),
        ) {
            let mut writer = Writer::new();
            for (kind, value) in &written {
                writer.put(*kind, value);
            }
            let bytes = writer.bytes().expect("written");
            let read = read(&bytes).expect("read back");
            let read: Vec<(u16, Vec<u8>)> = read
                .iter()
                .map(|Attribute { kind, value }| (*kind, value.to_vec()))
                .collect();
            proptest::prop_assert_eq!(read, written);
        }

        /// Verifies: REQ-NETLINK-20. Technique: property. Oracle: invariant.
        /// Property: any bytes are read or refused, never a panic, and an
        /// attribute read lies within them.
        #[test]
        fn any_bytes_are_read_as_attributes_or_refused(
            bytes in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            if let Ok(read) = read(&bytes) {
                let total: usize = read.iter().map(|found| found.value.len() + 4).sum();
                proptest::prop_assert!(total <= bytes.len());
            }
        }
    }
}
