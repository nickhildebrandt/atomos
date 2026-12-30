// SPDX-License-Identifier: Apache-2.0

//! Netlink's attributes (`struct nlattr`, netlink(7)), read and written for
//! every family atomos speaks -- the route family, the sockets'
//! diagnostics, the generic controller, ethtool, nl80211 and `nf_tables`
//! (decision 0312, point 5, and its amendments of 2026-12-28 and
//! 2026-12-29): a type, a length that counts the header's four bytes, the
//! value, and padding to the next multiple of four.
//!
//! **Read whole or refused.** An attribute whose length is less than its
//! header or reaches past what holds it, a value of the wrong size for its
//! type, a string without its NUL or in no UTF-8 is [`Malformed`]: a value
//! passed over would read as one not said. So are bytes left after the
//! last attribute, fewer than a header: an attribute's padding is its own,
//! counted where it ends, and the kernel writes none beyond it -- its strict
//! reading (`NL_VALIDATE_TRAILING`) refuses them, its lax one warns of them.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::Buffer;

/// `NLA_F_NESTED`: the attribute holds attributes.
pub const NESTED: u16 = 0x8000;

/// `NLA_F_NET_BYTEORDER`: the attribute's value is in network byte order.
pub const NETWORK_ORDER: u16 = 0x4000;

/// The type of an attribute, its two flags masked off (`NLA_TYPE_MASK`).
const TYPE: u16 = !(NESTED | NETWORK_ORDER);

/// The size of an attribute's header: its length and its type.
const HEADER: usize = 4;

/// Bytes that are no attributes of the kind they were read as. The
/// decoder's bytes are never quoted (CONTRIBUTING §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("netlink attributes that cannot be read as their family says them")]
pub struct Malformed;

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
/// reaches past `bytes`, and for bytes after the last attribute and its
/// padding.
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
    if rest.is_empty() {
        Ok(attributes)
    } else {
        Err(Malformed)
    }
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

/// A value longer than an attribute's length can say: 64 KiB less its
/// header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a netlink attribute longer than its length can say")]
pub struct Overlong;

/// What a [`Writer`] may write: plain bytes alone, or a key too.
pub trait Kind: sealed::Sealed + Copy + Default + std::fmt::Debug + PartialEq + Eq {}

/// A writer of plain bytes alone, whose bytes are handed on as a vector
/// ([`Buffer::into_vec`]): every request but one that sets a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Plain;

/// A writer that may write a key ([`Writer::secret`]): its bytes go into
/// the command it writes alone ([`crate::generic::Command::keyed`]), never
/// to a caller as plain bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Keyed;

impl Kind for Plain {}
impl Kind for Keyed {}

/// Whether a writer of this kind may hold what a writer of the kind `J`
/// wrote ([`Writer::nested`]): a keyed writer holds a plain one's bytes, a
/// plain writer never a keyed one's.
pub trait Holds<J: Kind>: Kind {}

impl Holds<Plain> for Plain {}
impl Holds<Plain> for Keyed {}
impl Holds<Keyed> for Keyed {}

mod sealed {
    /// No kind but this module's.
    pub trait Sealed {}

    impl Sealed for super::Plain {}
    impl Sealed for super::Keyed {}
}

/// Attributes written one after another, each padded to four bytes, into
/// one [`Buffer`]: a nest is written in place, so a key a request carries
/// -- a WireGuard device's private key, a peer's preshared key -- is copied
/// nowhere else. A key is written by a [`Keyed`] writer alone, through the
/// secret type ([`Writer::secret`]), which marks the buffer: from then on
/// it wipes what it leaves as it grows and when it goes (decision 0156). A
/// [`Plain`] writer holds no key and wipes nothing. Its `Debug` says how
/// much it holds, never what.
#[derive(Clone, PartialEq, Eq)]
pub struct Writer<K: Kind = Plain> {
    bytes: Buffer,
    overlong: bool,
    kind: std::marker::PhantomData<K>,
}

impl<K: Kind> std::fmt::Debug for Writer<K> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Writer")
            .field("length", &self.bytes.len())
            .field("overlong", &self.overlong)
            .finish()
    }
}

impl Default for Writer<Plain> {
    fn default() -> Self {
        Self::new()
    }
}

impl Writer<Plain> {
    /// A writer of plain bytes that has written nothing.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bytes: Buffer::new(),
            overlong: false,
            kind: std::marker::PhantomData,
        }
    }

    /// What was written, its buffer handed on whole.
    ///
    /// # Errors
    ///
    /// [`Overlong`] where a value was longer than an attribute's length can
    /// say: what was written is no request, as a length cut short would
    /// frame the rest of the value as further attributes.
    pub fn bytes(self) -> Result<Buffer, Overlong> {
        self.written()
    }
}

impl Writer<Keyed> {
    /// A writer that may write a key and has written nothing.
    #[must_use]
    pub fn keyed() -> Self {
        Self {
            bytes: Buffer::new(),
            overlong: false,
            kind: std::marker::PhantomData,
        }
    }

    /// An attribute of `kind` holding a key, the one way a key is written:
    /// it takes the secret type alone, and marks the buffer, which wipes
    /// from then on what it leaves as it grows and when it goes (decision
    /// 0156). A plain writer has no such way, and its `put` takes bytes, so
    /// neither compiles:
    ///
    /// ```compile_fail
    /// let key = atomos_secret::Key::default();
    /// atomos_netlink::attributes::Writer::new().put(1, &key);
    /// ```
    ///
    /// ```compile_fail
    /// let key = atomos_secret::Key::default();
    /// atomos_netlink::attributes::Writer::new().secret(1, &key);
    /// ```
    pub fn secret(&mut self, kind: u16, key: &atomos_secret::Key) -> &mut Self {
        self.bytes.mark_secret();
        self.put(kind, key.expose_secret())
    }

    /// What was written, into the command it is ([`crate::generic::Command::keyed`])
    /// alone.
    pub(crate) fn bytes(self) -> Result<Buffer, Overlong> {
        self.written()
    }
}

impl<K: Kind> Writer<K> {
    /// What was written, or [`Overlong`].
    fn written(mut self) -> Result<Buffer, Overlong> {
        if self.overlong {
            return Err(Overlong);
        }
        Ok(std::mem::take(&mut self.bytes))
    }

    /// The header of an attribute of `kind` whose value is `length` bytes
    /// long, written where its length can say it; none, and what was
    /// written no request, where it cannot.
    fn header(&mut self, kind: u16, length: usize) -> bool {
        let Ok(length) = u16::try_from(HEADER + length) else {
            self.overlong = true;
            return false;
        };
        self.bytes.extend_from_slice(&length.to_ne_bytes());
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        true
    }

    /// An attribute of `kind` -- its flags among its bits -- holding `value`.
    pub fn put(&mut self, kind: u16, value: &[u8]) -> &mut Self {
        if self.header(kind, value.len()) {
            self.bytes.extend_from_slice(value);
            self.bytes.pad();
        }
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

    /// An attribute of a 16-bit number in the host's order.
    pub fn u16(&mut self, kind: u16, value: u16) -> &mut Self {
        self.put(kind, &value.to_ne_bytes())
    }

    /// An attribute of an IP address: four bytes of IPv4, sixteen of IPv6.
    pub fn address(&mut self, kind: u16, value: IpAddr) -> &mut Self {
        match value {
            IpAddr::V4(address) => self.put(kind, &address.octets()),
            IpAddr::V6(address) => self.put(kind, &address.octets()),
        }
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
        if self.header(kind, value.len() + 1) {
            self.bytes.extend_from_slice(value.as_bytes());
            self.bytes.extend_from_slice(&[0]);
            self.bytes.pad();
        }
        self
    }

    /// An attribute that holds the attributes `inner` writes, flagged as
    /// nested (`NLA_F_NESTED`), as the strict policies of generic families
    /// ask: written in place, its length set once they are.
    pub fn nest(&mut self, kind: u16, inner: impl FnOnce(&mut Self)) -> &mut Self {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&[0; HEADER]);
        inner(self);
        match u16::try_from(self.bytes.len() - start) {
            Ok(length) => {
                self.bytes[start..start + 2].copy_from_slice(&length.to_ne_bytes());
                self.bytes[start + 2..start + HEADER]
                    .copy_from_slice(&(kind | NESTED).to_ne_bytes());
            }
            Err(_) => self.overlong = true,
        }
        self
    }

    /// An attribute of `kind` holding what `inner` wrote, flagged as
    /// holding attributes (`NLA_F_NESTED`), as [`Writer::nest`] writes one
    /// for a writer already filled: its bytes copied into this one, and
    /// with them its mark where a key was written into it. A plain writer
    /// holds no keyed writer's bytes:
    ///
    /// ```compile_fail
    /// use atomos_netlink::attributes::Writer;
    /// Writer::new().nested(1, &Writer::keyed());
    /// ```
    pub fn nested<J: Kind>(&mut self, kind: u16, inner: &Writer<J>) -> &mut Self
    where
        K: Holds<J>,
    {
        self.overlong |= inner.overlong;
        if self.header(kind | NESTED, inner.bytes.len()) {
            self.bytes.extend_from_buffer(&inner.bytes);
            self.bytes.pad();
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{
        Attribute, Malformed, Overlong, Writer, by_kind, read, string_of, u8_of, u16_of, u32_of,
    };
    use super::{u32_network, u64_network};

    /// Verifies: REQ-NETLINK-32. Technique: equivalence classes. Oracle:
    /// specification. A key written marks the keyed writer's buffer, a nest
    /// of it and the keyed writer it is nested into, as wiping; a keyed
    /// writer that wrote no key, and a plain one, do not.
    #[test]
    fn a_key_written_marks_the_buffer_as_wiping() {
        let key = atomos_secret::Key::init_with_mut(|key| key.fill(7));
        let mut plain = Writer::new();
        plain.u32(1, 7).put(2, &[7; 32]).nest(3, |nest| {
            nest.u8(1, 1);
        });
        let plain = plain.bytes().expect("written");
        assert!(!plain.wipes());
        assert_eq!(plain.into_vec().len(), 56);
        let mut keyless = Writer::keyed();
        keyless.u32(1, 7).nested(2, &Writer::new());
        assert!(!keyless.bytes().expect("written").wipes());
        let mut keyed = Writer::keyed();
        keyed.u32(1, 7).nest(3, |nest| {
            nest.secret(2, &key);
        });
        let mut outer = Writer::keyed();
        outer.u32(1, 7);
        outer.nested(4, &keyed);
        assert!(keyed.bytes().expect("written").wipes());
        let outer = outer.bytes().expect("written");
        assert!(outer.wipes());
        assert_eq!(outer.len(), 60);
    }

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
            bytes[..],
            [
                &[5, 0, 1, 0, 7, 0, 0, 0][..],
                &[7, 0, 2, 0, b'l', b'o', 0, 0],
                &[4, 0, 3, 0],
                &[8, 0, 4, 0x40, 0, 0, 0, 1],
                &[12, 0, 5, 0x80, 8, 0, 1, 0, 2, 0, 0, 0],
            ]
            .concat()[..]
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
        // Fewer bytes than a header after an attribute and its padding, or
        // alone where a nest's attributes are, are no padding: a value
        // passed over.
        assert_eq!(read(&[4, 0, 1, 0, 0, 0]), Err(Malformed));
        assert_eq!(read(&[5, 0, 1, 0, 9, 0, 0, 0, 17]), Err(Malformed));
        assert_eq!(read(&[17]), Err(Malformed));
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
