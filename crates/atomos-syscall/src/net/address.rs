// SPDX-License-Identifier: MIT OR Apache-2.0

//! Follows `rustix`: `src/backend/libc/net/addr.rs`,
//! `src/backend/libc/net/read_sockaddr.rs`,
//! `src/backend/libc/net/write_sockaddr.rs`, `src/net/addr.rs`,
//! `src/net/socket_addr_any.rs`; holding each address as the bytes the kernel
//! reads is atomos's own (decision 0125).
//!
//! A socket's address, held as the bytes the kernel reads and writes.
//!
//! Every address here is its wire form: the family in the machine's order,
//! then the family's own fields -- a port and an IP address in the
//! network's order, a path, a netlink port. It is written and read by safe
//! code, field by field, and handed to the kernel as a byte slice with its
//! length: no C structure of an address is ever made or read, so none has
//! padding to leave unwritten or a union to read in the wrong variant.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroU16;
use std::path::Path;

use atomos_syscall_process::Errno;

use super::{AddressFamily, Protocol};
use crate::malformed::{Malformed, field};

/// The longest address of any family: `struct sockaddr_storage`.
pub(crate) const LONGEST: usize = 128;

/// The bytes of a Unix socket's path, `sun_path`, its NUL included.
const UNIX_PATH: usize = 108;

/// The length of `struct sockaddr_un`: the family and the path.
const UNIX: usize = 2 + UNIX_PATH;

/// The bytes of `struct sockaddr_alg`'s `salg_type` and `salg_name`, each
/// with its NUL.
const ALG_KIND: usize = 14;
const ALG_NAME: usize = 64;

/// `bytes` at the start of `L` bytes of nought, as many of them as fit: a
/// name, a path or an address laid in its field, whose length its maker
/// has bounded.
fn laid<const L: usize>(bytes: &[u8]) -> [u8; L] {
    let mut field = [0; L];
    for (into, &byte) in field.iter_mut().zip(bytes) {
        *into = byte;
    }
    field
}

/// An address [`bind`](super::bind), [`connect`](super::connect) and
/// [`sendto`](super::sendto) take: one of this module's, or the standard
/// library's IP address of a socket.
///
/// Sealed: only these say what bytes the kernel reads.
pub trait SocketAddress: sealed::Sealed {
    /// The address's bytes, as the kernel reads them.
    #[doc(hidden)]
    fn encoded(&self) -> Encoded;
}

/// What keeps [`SocketAddress`] this crate's to implement.
pub(super) mod sealed {
    /// What only this crate implements.
    pub trait Sealed {}
}

/// An address's bytes, as many as its family's form takes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct Encoded {
    bytes: [u8; LONGEST],
    length: usize,
}

impl Encoded {
    /// An address of `family` whose fields after the family are `fields`.
    /// Every family's form fits: the longest, `struct sockaddr_un`, is 110
    /// bytes of the 128 `struct sockaddr_storage` holds.
    pub(super) fn of(family: AddressFamily, fields: &[&[u8]]) -> Self {
        let mut bytes = [0_u8; LONGEST];
        let family = family.raw().to_ne_bytes();
        let length = bytes
            .iter_mut()
            .zip(family.iter().chain(fields.iter().copied().flatten()))
            .map(|(into, &byte)| *into = byte)
            .count();
        Self { bytes, length }
    }

    /// The bytes the kernel reads.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

/// Any family's address, as the kernel wrote it (`getsockname(2)`,
/// `recvfrom(2)`): handed back to [`sendto`](super::sendto) as it is, or
/// read as an IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrAny {
    bytes: [u8; LONGEST],
    length: usize,
}

impl SocketAddrAny {
    /// The address the kernel wrote: the first `length` of `bytes`, never
    /// more than they hold (SC-6).
    pub(crate) fn written(bytes: [u8; LONGEST], length: usize) -> Self {
        Self {
            bytes,
            length: length.min(LONGEST),
        }
    }

    /// The address whose bytes are `bytes`, as the kernel writes one.
    /// Called outside this crate by atomos-instance-listener's test
    /// `program`, atomos-intrusion-detection's unit tests of
    /// `capture::reader` and the fuzz targets `read_socket_address` and
    /// `read_kernel_uevent`.
    ///
    /// # Errors
    ///
    /// [`Malformed::TooLong`] for more bytes than any address has (128,
    /// `struct sockaddr_storage`).
    pub fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut held = [0_u8; LONGEST];
        held.get_mut(..bytes.len())
            .ok_or(Malformed::TooLong {
                length: bytes.len(),
                longest: LONGEST,
            })?
            .copy_from_slice(bytes);
        Ok(Self::written(held, bytes.len()))
    }

    /// Its family, as the kernel numbers it; `None` for an address too
    /// short to say one. Called outside this crate by the fuzz target
    /// `read_socket_address`.
    #[must_use]
    pub fn family(&self) -> Option<AddressFamily> {
        self.bytes()
            .first_chunk::<2>()
            .map(|family| AddressFamily::from_raw(u16::from_ne_bytes(*family)))
    }

    /// Its bytes, where it is an address of `family` and of its structure's
    /// length `L` -- the whole structure, which the kernel always writes for
    /// the family.
    fn fields<const L: usize>(&self, family: AddressFamily) -> Result<&[u8; L], Malformed> {
        self.bytes()
            .first_chunk::<L>()
            .filter(|_| self.length == L && self.family() == Some(family))
            .ok_or(Malformed::Address {
                family: self.family().map(AddressFamily::raw),
                length: self.length,
                expected: family.raw(),
                expected_length: L,
            })
    }

    /// The bytes the kernel wrote: never more than an address holds, as
    /// [`written`](Self::written) bounds them.
    fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }

    /// How the frame a packet socket received with this address came by
    /// its card: `sll_pkttype`, the eleventh byte of `struct sockaddr_ll`
    /// (after the family, the protocol, the card's index and the hardware
    /// type). `None` for an address of another family, or one too short to
    /// hold it.
    #[must_use]
    pub fn packet_type(&self) -> Option<super::packet::PacketType> {
        if self.family() != Some(AddressFamily::PACKET) {
            return None;
        }
        self.bytes()
            .get(10)
            .map(|&number| super::packet::PacketType::of(number))
    }
}

/// `struct sockaddr_in`'s length.
const INET: usize = 16;

/// `struct sockaddr_in6`'s length.
const INET6: usize = 28;

impl TryFrom<SocketAddrAny> for SocketAddrV4 {
    type Error = Malformed;

    /// The address, where it is an IPv4 address of `sockaddr_in`'s length.
    fn try_from(address: SocketAddrAny) -> Result<Self, Malformed> {
        let bytes = address.fields::<INET>(AddressFamily::INET)?;
        let port = u16::from_be_bytes(field::<2, 2, INET>(bytes));
        let ip = Ipv4Addr::from(field::<4, 4, INET>(bytes));
        Ok(SocketAddrV4::new(ip, port))
    }
}

impl TryFrom<SocketAddrAny> for SocketAddrV6 {
    type Error = Malformed;

    /// The address, where it is an IPv6 address of `sockaddr_in6`'s length.
    /// The flow information and the scope are read as the standard library
    /// writes them to the kernel (see the writer below), in the machine's
    /// order, so that an address read here and handed to the standard
    /// library's sockets is the address the kernel wrote: a flow label the
    /// kernel wrote is the one std's `UdpSocket::send_to` sends again
    /// (`net::message`'s test
    /// `a_flow_label_the_kernel_wrote_is_sent_again_by_the_standard_library_s_socket`).
    fn try_from(address: SocketAddrAny) -> Result<Self, Malformed> {
        let bytes = address.fields::<INET6>(AddressFamily::INET6)?;
        Ok(SocketAddrV6::new(
            Ipv6Addr::from(field::<8, 16, INET6>(bytes)),
            u16::from_be_bytes(field::<2, 2, INET6>(bytes)),
            u32::from_ne_bytes(field::<4, 4, INET6>(bytes)),
            u32::from_ne_bytes(field::<24, 4, INET6>(bytes)),
        ))
    }
}

impl TryFrom<SocketAddrAny> for SocketAddr {
    type Error = Malformed;

    /// The address, where it is an IP address of either version; refused
    /// as no IPv6 address where its family is neither.
    fn try_from(address: SocketAddrAny) -> Result<Self, Malformed> {
        if address.family() == Some(AddressFamily::INET) {
            SocketAddrV4::try_from(address).map(SocketAddr::V4)
        } else {
            SocketAddrV6::try_from(address).map(SocketAddr::V6)
        }
    }
}

impl sealed::Sealed for SocketAddrAny {}

impl SocketAddress for SocketAddrAny {
    fn encoded(&self) -> Encoded {
        Encoded {
            bytes: self.bytes,
            length: self.length,
        }
    }
}

impl sealed::Sealed for SocketAddrV4 {}

impl SocketAddress for SocketAddrV4 {
    fn encoded(&self) -> Encoded {
        Encoded::of(
            AddressFamily::INET,
            &[&self.port().to_be_bytes(), &self.ip().octets(), &[0; 8]],
        )
    }
}

impl sealed::Sealed for SocketAddrV6 {}

impl SocketAddress for SocketAddrV6 {
    fn encoded(&self) -> Encoded {
        // The flow information and the scope as the standard library hands
        // them to the kernel: as their values are, in the machine's order.
        // That is a decision (archreview-r74 Q2-2): the crate takes and
        // gives std's `SocketAddrV6`, whose values std writes unchanged, so
        // an address read back here and sent by std's sockets, or the
        // reverse, is the one the kernel holds; rustix writes and reads the
        // flow information in the network's order instead.
        Encoded::of(
            AddressFamily::INET6,
            &[
                &self.port().to_be_bytes(),
                &self.flowinfo().to_ne_bytes(),
                &self.ip().octets(),
                &self.scope_id().to_ne_bytes(),
            ],
        )
    }
}

impl sealed::Sealed for SocketAddr {}

impl SocketAddress for SocketAddr {
    fn encoded(&self) -> Encoded {
        match self {
            SocketAddr::V4(address) => address.encoded(),
            SocketAddr::V6(address) => address.encoded(),
        }
    }
}

/// A Unix socket's address, `struct sockaddr_un`: a path, or a name in the
/// abstract namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrUnix {
    encoded: [u8; UNIX],
    length: usize,
}

impl SocketAddrUnix {
    /// The address of a path: at most 107 bytes, without a NUL. `sun_path`
    /// holds 108 bytes (unix(7)), and the address always ends the path with
    /// a NUL of its own, the 108th at the most.
    ///
    /// That is a decision: Linux also takes a path of 108 bytes without its
    /// NUL, read by the address's length, and rustix 1.1.7 makes one --
    /// but a program that reads `sun_path` as a C string reads past it, so
    /// no address of this crate's is ever without its NUL.
    ///
    /// An empty path is none: its NUL alone would be the abstract name of
    /// no bytes ([`new_abstract_name`](Self::new_abstract_name)), where C's
    /// `SUN_LEN` form gives an unnamed socket -- and an unnamed socket is
    /// one never bound.
    ///
    /// # Errors
    ///
    /// [`Errno::NAMETOOLONG`] for a longer path, [`Errno::INVAL`] for one
    /// with a NUL, [`Errno::NOENT`] for an empty one, as the kernel answers
    /// an empty path name.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, Errno> {
        let path = path.as_ref().as_os_str().as_encoded_bytes();
        if path.is_empty() {
            return Err(Errno::NOENT);
        }
        if path.contains(&0) {
            return Err(Errno::INVAL);
        }
        if path.len() >= UNIX_PATH {
            return Err(Errno::NAMETOOLONG);
        }
        Ok(Self::with(&[path, &[0]]))
    }

    /// The address of a name in the abstract namespace: at most 107 bytes,
    /// any of them, after the NUL that says it is abstract.
    ///
    /// # Errors
    ///
    /// [`Errno::NAMETOOLONG`] for a longer name.
    pub fn new_abstract_name(name: &[u8]) -> Result<Self, Errno> {
        if name.len() >= UNIX_PATH {
            return Err(Errno::NAMETOOLONG);
        }
        Ok(Self::with(&[&[0], name]))
    }

    /// The address made of `parts` after the family.
    fn with(parts: &[&[u8]]) -> Self {
        let encoded = Encoded::of(AddressFamily::UNIX, parts);
        Self {
            encoded: field::<0, UNIX, LONGEST>(&encoded.bytes),
            length: encoded.length,
        }
    }
}

impl sealed::Sealed for SocketAddrUnix {}

impl SocketAddress for SocketAddrUnix {
    fn encoded(&self) -> Encoded {
        Encoded {
            bytes: laid(&self.encoded),
            length: self.length,
        }
    }
}

/// An address of the kernel's crypto API, `struct sockaddr_alg`: the kind
/// of algorithm and its name. Made in this crate alone: the crypto API is
/// reached through [`crate::net::alg`], whose SHA-256 is the programs'
/// that link the C library alone (CONTRIBUTING.md §13); no other crate
/// makes an address of its own.
///
/// ```compile_fail
/// let _ = atomos_syscall::net::SocketAddrAlg::new("hash", "sha256");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SocketAddrAlg {
    kind: [u8; ALG_KIND],
    name: [u8; ALG_NAME],
}

impl SocketAddrAlg {
    /// The address of the algorithm `name` of `kind` (`hash`, `sha256`).
    ///
    /// # Errors
    ///
    /// [`Errno::NAMETOOLONG`] for a kind of 14 bytes or more or a name of 64
    /// or more: each ends with a NUL inside its field.
    pub(crate) fn new(kind: &str, name: &str) -> Result<Self, Errno> {
        let (kind, name) = (kind.as_bytes(), name.as_bytes());
        if kind.len() >= ALG_KIND || name.len() >= ALG_NAME {
            return Err(Errno::NAMETOOLONG);
        }
        Ok(Self {
            kind: laid(kind),
            name: laid(name),
        })
    }
}

impl sealed::Sealed for SocketAddrAlg {}

impl SocketAddress for SocketAddrAlg {
    fn encoded(&self) -> Encoded {
        // `salg_feat` and `salg_mask`, nought: no feature asked or masked.
        Encoded::of(AddressFamily::ALG, &[&self.kind, &[0; 8], &self.name])
    }
}

/// A packet socket's address, `struct sockaddr_ll` (packet(7)): the frames
/// of one protocol on one card, and the hardware address a frame is sent
/// to -- what binds a packet socket to a card, and what `sendto` on it
/// names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrLink {
    protocol: Protocol,
    index: u32,
    hardware: [u8; 6],
}

impl SocketAddrLink {
    /// The frames of `protocol` on the card whose index is `index`
    /// (`atomos_syscall_process::netdevice::name_to_index`), to the Ethernet
    /// address `hardware` where one is sent.
    #[must_use]
    pub const fn new(protocol: Protocol, index: u32, hardware: [u8; 6]) -> Self {
        Self {
            protocol,
            index,
            hardware,
        }
    }
}

impl sealed::Sealed for SocketAddrLink {}

impl SocketAddress for SocketAddrLink {
    fn encoded(&self) -> Encoded {
        // `sll_protocol` is the protocol as packet(7) takes it, in the
        // network's order already: its 16 bits as they lie in memory.
        let protocol = self.protocol.as_raw().to_ne_bytes();
        let address: [u8; 8] = laid(&self.hardware);
        // `sll_hatype` and `sll_pkttype` are the kernel's to say on a
        // receive and nought on a send; `sll_halen`, an Ethernet address's
        // six bytes.
        Encoded::of(
            AddressFamily::PACKET,
            &[
                &[protocol[0], protocol[1]],
                &self.index.to_ne_bytes(),
                &[0; 3],
                &[6],
                &address,
            ],
        )
    }
}

/// The bytes of a network card's name, its NUL included: `IFNAMSIZ`.
const CARD_NAME: usize = 16;

/// `PX_PROTO_OE`: PPPoE, the protocol of `AF_PPPOX` this address is of.
const PPPOE: u32 = 0;

/// A PPPoE session's address, `struct sockaddr_pppox` of `PX_PROTO_OE`
/// (`if_pppox.h`): the session's number, the access concentrator's Ethernet
/// address and the card the session runs on -- what `connect` on an
/// `AF_PPPOX` socket makes a channel of the kernel's PPP of, which carries
/// the session's frames with that number to that concentrator out of that
/// card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrPppoe {
    session: NonZeroU16,
    concentrator: [u8; 6],
    card: [u8; CARD_NAME],
}

impl SocketAddrPppoe {
    /// The session `session` with the access concentrator `concentrator`
    /// on the card named `card`. Session nought is none: the kernel reads
    /// a connect to it as the end of the socket's session.
    ///
    /// # Errors
    ///
    /// [`Errno::NODEV`] for a name no card can have: empty, 16 bytes or
    /// more, or with a NUL.
    pub fn new(session: NonZeroU16, concentrator: [u8; 6], card: &str) -> Result<Self, Errno> {
        let name = card.as_bytes();
        if name.is_empty() || name.len() >= CARD_NAME || name.contains(&0) {
            return Err(Errno::NODEV);
        }
        Ok(Self {
            session,
            concentrator,
            card: laid(name),
        })
    }
}

impl sealed::Sealed for SocketAddrPppoe {}

impl SocketAddress for SocketAddrPppoe {
    fn encoded(&self) -> Encoded {
        // The structure is packed: `sa_protocol` right after the family,
        // then `struct pppoe_addr` -- the session's number in the network's
        // order, the concentrator's address, the card's name -- inside a
        // union no longer than it.
        Encoded::of(
            AddressFamily::PPPOX,
            &[
                &PPPOE.to_ne_bytes(),
                &self.session.get().to_be_bytes(),
                &self.concentrator,
                &self.card,
            ],
        )
    }
}

/// The bytes of a vsock address, `struct sockaddr_vm`: its family, two
/// reserved, the port, the context ID, the flags and three of nought.
const VSOCK: usize = 16;

/// The length of `struct sockaddr_nl`: the family, a pad, the port and the
/// groups.
const NETLINK: usize = 12;

/// A vsock address, `struct sockaddr_vm` (vsock(7)): a machine's context ID
/// and a port on it. The host's kernel gives every virtual machine its
/// context ID; an address the kernel wrote at a connection
/// ([`accept_from`](super::accept_from)) names the peer's machine by it,
/// whatever the peer says of itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddrVsock {
    cid: u32,
    port: u32,
}

impl SocketAddrVsock {
    /// `VMADDR_CID_ANY`: every context ID of this machine, as a listener
    /// binds. Called outside this crate by atomos-instance-listener's test
    /// `program`.
    pub const ANY_CID: u32 = u32::MAX;
    /// `VMADDR_CID_LOCAL`: this machine itself, over the loopback transport
    /// -- the context ID a caller on the listener's own machine has. Called
    /// outside this crate by atomos-instance-listener's test `program`.
    pub const LOCAL_CID: u32 = 1;
    /// `VMADDR_PORT_ANY`: a port the kernel chooses, as a bind takes it.
    /// Called outside this crate by atomos-instance-listener's test
    /// `program`.
    pub const ANY_PORT: u32 = u32::MAX;

    /// The port `port` of the machine whose context ID is `cid`. Called
    /// outside this crate by atomos-instance-listener's test `program`.
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self { cid, port }
    }

    /// The machine's context ID.
    #[must_use]
    pub const fn cid(&self) -> u32 {
        self.cid
    }

    /// The port. Called outside this crate by atomos-instance-listener's
    /// test `program`.
    #[must_use]
    pub const fn port(&self) -> u32 {
        self.port
    }
}

impl TryFrom<SocketAddrAny> for SocketAddrVsock {
    type Error = Malformed;

    /// The address, where it is a vsock address of `sockaddr_vm`'s length.
    fn try_from(address: SocketAddrAny) -> Result<Self, Malformed> {
        let bytes = address.fields::<VSOCK>(AddressFamily::VSOCK)?;
        Ok(Self::new(
            u32::from_ne_bytes(field::<8, 4, VSOCK>(bytes)),
            u32::from_ne_bytes(field::<4, 4, VSOCK>(bytes)),
        ))
    }
}

impl TryFrom<SocketAddrAny> for super::netlink::SocketAddrNetlink {
    type Error = Malformed;

    /// The address, where it is a netlink address of `sockaddr_nl`'s
    /// length: its port and groups in the machine's order.
    fn try_from(address: SocketAddrAny) -> Result<Self, Malformed> {
        let bytes = address.fields::<NETLINK>(AddressFamily::NETLINK)?;
        Ok(Self::new(
            u32::from_ne_bytes(field::<4, 4, NETLINK>(bytes)),
            u32::from_ne_bytes(field::<8, 4, NETLINK>(bytes)),
        ))
    }
}

impl sealed::Sealed for SocketAddrVsock {}

impl SocketAddress for SocketAddrVsock {
    fn encoded(&self) -> Encoded {
        // `svm_reserved1` nought; the port and the context ID in the
        // machine's order; `svm_flags` nought (no `VMADDR_FLAG_TO_HOST`:
        // the connection goes where its context ID says) and `svm_zero`.
        Encoded::of(
            AddressFamily::VSOCK,
            &[
                &[0; 2],
                &self.port.to_ne_bytes(),
                &self.cid.to_ne_bytes(),
                &[0; 4],
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use atomos_syscall_process::Errno;
    use proptest::prelude::{any, prop, proptest};

    use super::{
        LONGEST, SocketAddrAlg, SocketAddrAny, SocketAddrLink, SocketAddrPppoe, SocketAddrUnix,
        SocketAddrVsock, SocketAddress,
    };
    use crate::malformed::Malformed;
    use crate::net::AddressFamily;
    use crate::net::netlink::SocketAddrNetlink;

    /// The refusal of an address of `family` and `length` read as one of
    /// `expected` and `expected_length`.
    fn refused(
        family: Option<AddressFamily>,
        length: usize,
        expected: AddressFamily,
        expected_length: usize,
    ) -> Malformed {
        Malformed::Address {
            family: family.map(AddressFamily::raw),
            length,
            expected: expected.raw(),
            expected_length,
        }
    }

    /// Technique: boundary (each structure's length, one byte less and one
    /// more) and partition (another family; too short to say one).
    /// Oracle: specification -- the kernel writes `sockaddr_in` (16 bytes),
    /// `sockaddr_in6` (28), `sockaddr_nl` (12) and `sockaddr_vm` (16) whole
    /// for their families (ip(7), ipv6(7), netlink(7), vsock(7)), so an
    /// address of another length or family is none of them, refused with
    /// the family and the length found.
    ///
    /// Verifies: REQ-SYSCALL-32
    #[test]
    fn an_address_is_read_only_as_its_family_s_whole_structure() {
        let v4 = round_trip(&SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 7));
        let v6 = round_trip(&SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7, 0, 0));
        let netlink = round_trip(&SocketAddrNetlink::new(5, 9));
        let vsock = round_trip(&SocketAddrVsock::new(3, 7));
        let cut = |address: SocketAddrAny, length| SocketAddrAny::written(address.bytes, length);
        for (whole, family, length) in [
            (v4, AddressFamily::INET, 16),
            (v6, AddressFamily::INET6, 28),
            (netlink, AddressFamily::NETLINK, 12),
            (vsock, AddressFamily::VSOCK, 16),
        ] {
            assert_eq!(whole.length, length);
            for other in [length - 1, length + 1, 8] {
                let refusal = refused(Some(family), other, family, length);
                let read = cut(whole, other);
                let said = match family {
                    AddressFamily::INET => SocketAddrV4::try_from(read).map(|_| ()),
                    AddressFamily::INET6 => SocketAddrV6::try_from(read).map(|_| ()),
                    AddressFamily::NETLINK => SocketAddrNetlink::try_from(read).map(|_| ()),
                    _ => SocketAddrVsock::try_from(read).map(|_| ()),
                };
                assert_eq!(said, Err(refusal), "{family:?} of {other} bytes");
            }
        }
        // The IPv4 form of eight bytes -- family, port and address, without
        // `sin_zero` -- is no address the kernel writes.
        assert_eq!(
            SocketAddr::try_from(cut(v4, 8)),
            Err(refused(
                Some(AddressFamily::INET),
                8,
                AddressFamily::INET,
                16
            ))
        );
        assert_eq!(
            SocketAddrNetlink::try_from(v4),
            Err(refused(
                Some(AddressFamily::INET),
                16,
                AddressFamily::NETLINK,
                12
            ))
        );
        assert_eq!(
            SocketAddrV4::try_from(cut(v4, 1)),
            Err(refused(None, 1, AddressFamily::INET, 16))
        );
    }

    /// The address read back as the kernel would have written it.
    fn round_trip(address: &impl SocketAddress) -> SocketAddrAny {
        let encoded = address.encoded();
        let mut bytes = [0_u8; LONGEST];
        bytes[..encoded.bytes().len()].copy_from_slice(encoded.bytes());
        SocketAddrAny::written(bytes, encoded.bytes().len())
    }

    #[test]
    fn each_form_is_the_length_and_layout_of_the_kernel_s_structure() {
        use linux_raw_sys::net as kernel;
        let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443).encoded();
        assert_eq!(v4.bytes().len(), size_of::<kernel::sockaddr_in>());
        assert_eq!(offset_of!(kernel::sockaddr_in, sin_port), 2);
        assert_eq!(offset_of!(kernel::sockaddr_in, sin_addr), 4);
        assert_eq!(&v4.bytes()[2..8], &[1, 187, 192, 0, 2, 1]);
        let v6 = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 8080, 7, 3).encoded();
        assert_eq!(v6.bytes().len(), size_of::<kernel::sockaddr_in6>());
        assert_eq!(offset_of!(kernel::sockaddr_in6, sin6_flowinfo), 4);
        assert_eq!(offset_of!(kernel::sockaddr_in6, sin6_addr), 8);
        assert_eq!(offset_of!(kernel::sockaddr_in6, sin6_scope_id), 24);
        let netlink = SocketAddrNetlink::new(5, 9).encoded();
        assert_eq!(
            netlink.bytes().len(),
            size_of::<linux_raw_sys::netlink::sockaddr_nl>()
        );
        assert_eq!(offset_of!(linux_raw_sys::netlink::sockaddr_nl, nl_pid), 4);
        assert_eq!(&netlink.bytes()[4..], &[5, 0, 0, 0, 9, 0, 0, 0]);
        assert_eq!(
            super::NETLINK,
            size_of::<linux_raw_sys::netlink::sockaddr_nl>()
        );
        assert_eq!(
            SocketAddrNetlink::try_from(SocketAddrAny::read(netlink.bytes()).expect("read")),
            Ok(SocketAddrNetlink::new(5, 9))
        );
        let alg = SocketAddrAlg::new("hash", "sha256")
            .expect("short")
            .encoded();
        assert_eq!(alg.bytes().len(), size_of::<libc::sockaddr_alg>());
        assert_eq!(offset_of!(libc::sockaddr_alg, salg_name), 24);
        assert_eq!(&alg.bytes()[2..6], b"hash");
        assert_eq!(&alg.bytes()[24..30], b"sha256");
        let unix = SocketAddrUnix::new("/run/x").expect("short").encoded();
        assert_eq!(unix.bytes(), b"\x01\x00/run/x\0");
        assert_eq!(size_of::<libc::sockaddr_un>(), 2 + super::UNIX_PATH);
        let abstract_name = SocketAddrUnix::new_abstract_name(b"name")
            .expect("short")
            .encoded();
        assert_eq!(abstract_name.bytes(), b"\x01\x00\0name");
        assert_eq!(size_of::<libc::sockaddr_storage>(), LONGEST);
        let link = SocketAddrLink::new(crate::net::eth::PPP_DISC, 3, [2, 0, 0, 0, 0, 9]).encoded();
        assert_eq!(link.bytes().len(), size_of::<libc::sockaddr_ll>());
        assert_eq!(offset_of!(libc::sockaddr_ll, sll_protocol), 2);
        assert_eq!(offset_of!(libc::sockaddr_ll, sll_ifindex), 4);
        assert_eq!(offset_of!(libc::sockaddr_ll, sll_halen), 11);
        assert_eq!(offset_of!(libc::sockaddr_ll, sll_addr), 12);
        assert_eq!(
            &link.bytes()[..2],
            &AddressFamily::PACKET.raw().to_ne_bytes()
        );
        assert_eq!(&link.bytes()[2..4], &[0x88, 0x63], "in the network's order");
        assert_eq!(&link.bytes()[4..8], &3_i32.to_ne_bytes());
        assert_eq!(&link.bytes()[8..20], &[0, 0, 0, 6, 2, 0, 0, 0, 0, 9, 0, 0]);
    }

    /// Verifies: REQ-SYSCALL-4. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_pppoe_session_s_address_is_the_packed_sockaddr_pppox() {
        // if_pppox.h: `struct sockaddr_pppox` is packed -- `sa_family_t`,
        // `unsigned int sa_protocol`, then the union, whose largest member
        // is `struct pppoe_addr`: `sid_t sid` (big-endian), `unsigned char
        // remote[ETH_ALEN]`, `char dev[IFNAMSIZ]` -- 30 bytes, the length
        // `pppoe_connect` refuses any other than. The kernel's own reading
        // of it is the QEMU test of `ppp` (atomos-testkit).
        let session = std::num::NonZeroU16::new(0x1234).expect("a session");
        let concentrator = [0x02, 0, 0, 0, 0, 0x0a];
        let address = SocketAddrPppoe::new(session, concentrator, "eth0").expect("a card's name");
        let encoded = address.encoded();
        let bytes = encoded.bytes();
        assert_eq!(bytes.len(), 30);
        assert_eq!(&bytes[..2], &AddressFamily::PPPOX.raw().to_ne_bytes());
        assert_eq!(&bytes[2..6], &[0; 4], "PX_PROTO_OE");
        assert_eq!(&bytes[6..8], &[0x12, 0x34], "in the network's order");
        assert_eq!(&bytes[8..14], &concentrator);
        assert_eq!(&bytes[14..18], b"eth0");
        assert_eq!(&bytes[18..], &[0; 12]);
        // The longest name a card has, fifteen bytes, and none longer or
        // shorter: the kernel reads the field up to its NUL.
        assert!(SocketAddrPppoe::new(session, concentrator, &"c".repeat(15)).is_ok());
        for refused in ["", "c".repeat(16).as_str(), "e\0th"] {
            assert_eq!(
                SocketAddrPppoe::new(session, concentrator, refused),
                Err(Errno::NODEV),
                "{refused:?}"
            );
        }
        assert_eq!(
            AddressFamily::PPPOX.raw(),
            u16::try_from(linux_raw_sys::net::AF_PPPOX).expect("small")
        );
    }

    /// Verifies: REQ-SYSCALL-106. Technique: partition, boundary. Oracle: specification.
    /// The specification is `linux/vm_sockets.h`'s `struct sockaddr_vm`.
    #[test]
    fn a_vsock_address_is_the_kernel_s_sockaddr_vm_and_is_read_back_from_it() {
        // `struct sockaddr_vm`: `sa_family_t svm_family`, `unsigned short
        // svm_reserved1`, `unsigned int svm_port`, `unsigned int svm_cid`,
        // `__u8 svm_flags` and three bytes of nought -- the C library names
        // the last four `svm_zero` -- sixteen bytes, `struct sockaddr`'s.
        let address = SocketAddrVsock::new(0x0102_0304, 0x0a0b_0c0d);
        let encoded = address.encoded();
        let bytes = encoded.bytes();
        assert_eq!(bytes.len(), size_of::<libc::sockaddr_vm>());
        assert_eq!(bytes.len(), 16);
        assert_eq!(offset_of!(libc::sockaddr_vm, svm_port), 4);
        assert_eq!(offset_of!(libc::sockaddr_vm, svm_cid), 8);
        assert_eq!(offset_of!(libc::sockaddr_vm, svm_zero), 12);
        assert_eq!(&bytes[..2], &AddressFamily::VSOCK.raw().to_ne_bytes());
        assert_eq!(&bytes[2..4], &[0; 2], "svm_reserved1");
        assert_eq!(&bytes[4..8], &0x0a0b_0c0d_u32.to_ne_bytes());
        assert_eq!(&bytes[8..12], &0x0102_0304_u32.to_ne_bytes());
        assert_eq!(&bytes[12..], &[0; 4], "no flag, svm_zero");
        assert_eq!(SocketAddrVsock::try_from(round_trip(&address)), Ok(address));
        assert_eq!(address.cid(), 0x0102_0304);
        assert_eq!(address.port(), 0x0a0b_0c0d);
        // The kernel's own numbers for the context IDs and the port.
        assert_eq!(SocketAddrVsock::ANY_CID, libc::VMADDR_CID_ANY);
        assert_eq!(SocketAddrVsock::LOCAL_CID, libc::VMADDR_CID_LOCAL);
        assert_eq!(SocketAddrVsock::ANY_PORT, libc::VMADDR_PORT_ANY);
        assert_eq!(
            AddressFamily::VSOCK.raw(),
            u16::try_from(libc::AF_VSOCK).expect("small")
        );
        // Another family, or a form one byte short of sixteen, is no vsock
        // address; sixteen bytes are.
        let v4 = round_trip(&SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9));
        assert_eq!(
            SocketAddrVsock::try_from(v4),
            Err(refused(
                Some(AddressFamily::INET),
                16,
                AddressFamily::VSOCK,
                16
            ))
        );
        let whole = round_trip(&address);
        assert_eq!(
            SocketAddrVsock::try_from(SocketAddrAny::written(whole.bytes, 15)),
            Err(refused(
                Some(AddressFamily::VSOCK),
                15,
                AddressFamily::VSOCK,
                16
            ))
        );
        assert_eq!(
            SocketAddrVsock::try_from(SocketAddrAny::written(whole.bytes, 16)),
            Ok(address)
        );
    }

    /// An address is read from the bytes in its wire form, and bytes longer
    /// than any address are refused rather than read past.
    ///
    /// Verifies: SC-6
    #[test]
    fn an_address_is_read_from_its_bytes_and_no_longer_than_any_is() {
        let v4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 443);
        let read = SocketAddrAny::read(v4.encoded().bytes()).expect("read");
        assert_eq!(read, round_trip(&v4));
        assert_eq!(SocketAddrV4::try_from(read), Ok(v4));
        assert_eq!(
            SocketAddrAny::read(&[0; LONGEST]).map(|any| any.length),
            Ok(LONGEST)
        );
        assert_eq!(
            SocketAddrAny::read(&[0; LONGEST + 1]),
            Err(Malformed::TooLong {
                length: LONGEST + 1,
                longest: LONGEST
            })
        );
        assert_eq!(SocketAddrAny::read(&[]).map(|any| any.family()), Ok(None));
    }

    #[test]
    fn an_ip_address_is_read_back_as_it_was_written() {
        let v4 = SocketAddrV4::new(Ipv4Addr::new(10, 1, 2, 3), 53);
        assert_eq!(SocketAddrV4::try_from(round_trip(&v4)), Ok(v4));
        assert_eq!(
            SocketAddr::try_from(round_trip(&SocketAddr::V4(v4))),
            Ok(SocketAddr::V4(v4))
        );
        let v6 = SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            853,
            0x1234,
            2,
        );
        assert_eq!(SocketAddrV6::try_from(round_trip(&v6)), Ok(v6));
        assert_eq!(
            SocketAddr::try_from(round_trip(&SocketAddr::V6(v6))),
            Ok(SocketAddr::V6(v6))
        );
        assert_eq!(round_trip(&v6).family(), Some(AddressFamily::INET6));
        // Another family, or too short a form, is no IP address.
        let unix = round_trip(&SocketAddrUnix::new("/x").expect("short"));
        assert_eq!(
            SocketAddr::try_from(unix),
            Err(refused(
                Some(AddressFamily::UNIX),
                5,
                AddressFamily::INET6,
                28
            ))
        );
        assert_eq!(
            SocketAddrV6::try_from(round_trip(&v4)),
            Err(refused(
                Some(AddressFamily::INET),
                16,
                AddressFamily::INET6,
                28
            ))
        );
        let short = SocketAddrAny::written(round_trip(&v4).bytes, 4);
        assert_eq!(
            SocketAddrV4::try_from(short),
            Err(refused(
                Some(AddressFamily::INET),
                4,
                AddressFamily::INET,
                16
            ))
        );
        let shorter = SocketAddrAny::written([0; LONGEST], 1);
        assert_eq!(shorter.family(), None);
        assert_eq!(
            SocketAddrAny::written([0; LONGEST], LONGEST + 9).length,
            LONGEST
        );
        assert_eq!(round_trip(&round_trip(&v4)), round_trip(&v4));
    }

    #[test]
    fn a_name_too_long_for_its_field_or_with_a_nul_is_refused() {
        assert_eq!(
            SocketAddrUnix::new("a".repeat(108)),
            Err(Errno::NAMETOOLONG)
        );
        assert!(SocketAddrUnix::new("a".repeat(107)).is_ok());
        assert_eq!(SocketAddrUnix::new("/r\0n"), Err(Errno::INVAL));
        assert_eq!(
            SocketAddrUnix::new_abstract_name(&[7; 108]),
            Err(Errno::NAMETOOLONG)
        );
        assert!(SocketAddrUnix::new_abstract_name(&[0; 107]).is_ok());
        assert_eq!(
            SocketAddrAlg::new(&"k".repeat(14), "n"),
            Err(Errno::NAMETOOLONG)
        );
        assert_eq!(
            SocketAddrAlg::new("hash", &"n".repeat(64)),
            Err(Errno::NAMETOOLONG)
        );
    }

    /// Technique: boundary (the empty path; a path of one byte). Oracle:
    /// specification -- unix(7): a `sun_path` that starts with a NUL names
    /// the abstract namespace, and an unnamed socket is one never bound,
    /// whose address getsockname(2) says by its family alone; an empty path
    /// name is `ENOENT` (`path_resolution(7)`).
    ///
    /// Verifies: REQ-SYSCALL-18
    #[test]
    fn an_empty_path_is_no_address_and_an_unnamed_socket_is_never_bound() {
        assert_eq!(SocketAddrUnix::new(""), Err(Errno::NOENT));
        assert_eq!(
            round_trip(&SocketAddrUnix::new("a").expect("a path")).bytes(),
            [AddressFamily::UNIX.raw().to_ne_bytes().as_slice(), b"a\0"].concat()
        );
        let unnamed = crate::net::socket(AddressFamily::UNIX, crate::net::SocketType::STREAM, None)
            .expect("a socket");
        let said = crate::net::getsockname(&unnamed).expect("its address");
        assert_eq!(said.bytes(), AddressFamily::UNIX.raw().to_ne_bytes());
    }

    /// Technique: boundary value -- a path of 107 bytes, the most, and of
    /// 108. Oracle: unix(7) -- `sun_path` is 108 bytes, and a path ended by
    /// its NUL holds 107 at the most; the kernel binds the longest so made,
    /// and says it back whole (getsockname(2)).
    #[test]
    fn a_path_of_107_bytes_is_bound_with_its_nul_and_one_of_108_is_refused() {
        use std::os::fd::AsRawFd as _;
        let directory = tempfile::tempdir().expect("a directory");
        let opened = std::fs::File::open(directory.path()).expect("the directory");
        // Reached through the directory's descriptor (CONTRIBUTING 5d rule
        // 31), its name filled up to 107 bytes in all.
        let through = format!("/proc/self/fd/{}/", opened.as_raw_fd());
        let longest = format!("{through}{}", "s".repeat(107 - through.len()));
        let address = SocketAddrUnix::new(&longest).expect("107 bytes");
        assert_eq!(
            address.encoded().bytes().len(),
            size_of::<libc::sockaddr_un>()
        );
        assert_eq!(address.encoded().bytes()[2..109], *longest.as_bytes());
        assert_eq!(address.encoded().bytes()[109], 0);
        let socket = crate::net::socket(AddressFamily::UNIX, crate::net::SocketType::DGRAM, None)
            .expect("a socket");
        crate::net::bind(&socket, &address).expect("bound");
        assert_eq!(
            crate::net::getsockname(&socket).map(|bound| bound.bytes()[2..109].to_vec()),
            Ok(longest.into_bytes())
        );
        assert_eq!(
            SocketAddrUnix::new(format!("{through}{}", "s".repeat(108 - through.len()))),
            Err(Errno::NAMETOOLONG)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_ip_address_is_read_back_as_it_was_written(
            octets in any::<[u8; 16]>(), port in any::<u16>(), flow in any::<u32>(), scope in any::<u32>()
        ) {
            let v6 = SocketAddrV6::new(Ipv6Addr::from(octets), port, flow, scope);
            assert_eq!(SocketAddrV6::try_from(round_trip(&v6)), Ok(v6));
            let v4 = SocketAddrV4::new(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]), port);
            assert_eq!(SocketAddrV4::try_from(round_trip(&v4)), Ok(v4));
        }

        /// Verifies: REQ-SYSCALL-106. Technique: property. Oracle: relation.
        #[test]
        fn any_vsock_address_is_read_back_as_it_was_written(cid in any::<u32>(), port in any::<u32>()) {
            let vsock = SocketAddrVsock::new(cid, port);
            assert_eq!(SocketAddrVsock::try_from(round_trip(&vsock)), Ok(vsock));
        }

        #[test]
        fn any_bytes_the_kernel_might_write_are_read_without_a_panic(
            bytes in prop::collection::vec(any::<u8>(), LONGEST), length in 0..LONGEST * 2
        ) {
            let mut written = [0_u8; LONGEST];
            written.copy_from_slice(&bytes);
            let address = SocketAddrAny::written(written, length);
            let _ = SocketAddr::try_from(address);
            let _ = address.family();
        }
    }
}
