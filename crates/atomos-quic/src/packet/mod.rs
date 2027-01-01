// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/packet.rs`; lengths computed checked,
//! `ProtectedInitialHeader`'s `token_pos` gone, `PacketDecodeError` named
//! `Undecoded`.
//!
//! QUIC's packets (RFC 9000 section 17): the reader of a header as far as
//! it can be read before its protection comes off ([`PartialDecode`],
//! [`ProtectedHeader`]), the header whole once it has ([`Header`]), the
//! truncated packet number (RFC 9000 section 17.1 and appendix A) and the
//! writer of each kind of header.
//!
//! Every byte the readers take comes from a peer anywhere on the network:
//! each refuses what RFC 9000's grammar does not hold with a
//! [`Undecoded`], and none panics on any input.

use std::io;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{
    ConnectionId, MAX_CID_SIZE,
    coding::{self, ReadCoded, WriteCoded},
    crypto,
};

/// A QUIC packet's header read as far as it can be without its keys.
///
/// The packet number is under header protection (RFC 9001 section 5.4),
/// whose key belongs to the connection -- or, for an Initial, derives from
/// its destination ID -- so a header cannot be read whole at first. What
/// every version of QUIC writes alike (RFC 8999) is read first: the
/// destination ID, which finds the connection, and the version and the
/// packet's type, which say how the rest is read and unprotected.
#[derive(Debug)]
#[cfg_attr(test, derive(Clone))]
pub struct PartialDecode {
    plain_header: ProtectedHeader,
    buffer: io::Cursor<BytesMut>,
}

#[expect(
    clippy::len_without_is_empty,
    reason = "a packet being read is never empty: its header has a byte at least"
)]
impl PartialDecode {
    /// Begins to read the first QUIC packet of the datagram `bytes`, and
    /// gives back what follows it in the datagram: the further packets a
    /// long header's length leaves (RFC 9000 section 12.2).
    ///
    /// A short header's destination ID is read by `cid_parser`, whose IDs
    /// have a length of their own; a long header's version must be one of
    /// `supported_versions` but zero, Version Negotiation's; and the fixed
    /// bit must be set unless `grease_quic_bit` says the peer may clear it
    /// (RFC 9287).
    ///
    /// # Errors
    ///
    /// [`Undecoded::InvalidHeader`] where the header is not RFC 9000
    /// section 17's, [`Undecoded::Short`] where the datagram ends inside
    /// it or its length runs past the datagram's end, and
    /// [`Undecoded::UnsupportedVersion`] where a long header's
    /// version is not supported.
    pub fn new(
        bytes: BytesMut,
        cid_parser: &(impl ConnectionIdParser + ?Sized),
        supported_versions: &[u32],
        grease_quic_bit: bool,
    ) -> Result<(Self, Option<BytesMut>), Undecoded> {
        let mut buffer = io::Cursor::new(bytes);
        let plain_header =
            ProtectedHeader::decode(&mut buffer, cid_parser, supported_versions, grease_quic_bit)?;
        let datagram_length = buffer.get_ref().len();
        let packet_length = match plain_header.payload_len() {
            None => datagram_length,
            Some(length) => buffer
                .position()
                .checked_add(length)
                .and_then(|end| usize::try_from(end).ok())
                .filter(|end| *end <= datagram_length)
                .ok_or(Undecoded::Short {
                    at: datagram_length,
                    what: "payload, which its length says runs further",
                })?,
        };
        if packet_length == datagram_length {
            Ok((
                Self {
                    plain_header,
                    buffer,
                },
                None,
            ))
        } else {
            let rest = buffer.get_mut().split_off(packet_length);
            Ok((
                Self {
                    plain_header,
                    buffer,
                },
                Some(rest),
            ))
        }
    }

    /// The packet's bytes, its header's protection still on.
    pub(crate) fn data(&self) -> &[u8] {
        self.buffer.get_ref()
    }

    /// The header, where the packet is an Initial.
    pub(crate) fn initial_header(&self) -> Option<&ProtectedInitialHeader> {
        self.plain_header.as_initial()
    }

    /// Whether the header is a long one (RFC 9000 section 17.2).
    pub(crate) fn has_long_header(&self) -> bool {
        !matches!(self.plain_header, ProtectedHeader::Short { .. })
    }

    /// Whether the packet is an Initial.
    pub(crate) fn is_initial(&self) -> bool {
        self.space() == Some(SpaceId::Initial)
    }

    /// The packet number space of the packet, none for a Retry and a
    /// Version Negotiation, which have no number.
    pub(crate) fn space(&self) -> Option<SpaceId> {
        match self.plain_header {
            ProtectedHeader::Initial { .. } => Some(SpaceId::Initial),
            ProtectedHeader::Long {
                ty: LongType::Handshake,
                ..
            } => Some(SpaceId::Handshake),
            ProtectedHeader::Long {
                ty: LongType::ZeroRtt,
                ..
            }
            | ProtectedHeader::Short { .. } => Some(SpaceId::Data),
            ProtectedHeader::Retry { .. } | ProtectedHeader::VersionNegotiate { .. } => None,
        }
    }

    /// Whether the packet is a 0-RTT one.
    pub(crate) fn is_0rtt(&self) -> bool {
        match self.plain_header {
            ProtectedHeader::Long { ty, .. } => ty == LongType::ZeroRtt,
            _ => false,
        }
    }

    /// The destination connection ID of the packet
    #[must_use]
    pub fn dst_cid(&self) -> &ConnectionId {
        self.plain_header.dst_cid()
    }

    /// The length of the packet being read, in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buffer.get_ref().len()
    }

    /// Takes the header's protection off with `header_crypto`, the header
    /// key of the packet's space, and reads its packet number: the packet
    /// whole, its payload still protected. A Retry and a Version
    /// Negotiation, which have no protection, need no key.
    ///
    /// # Errors
    ///
    /// [`Undecoded::InvalidHeader`] where the space has no key, the
    /// packet is too short to hold the sample header protection takes (RFC
    /// 9001 section 5.4.2) or the protection does not come off.
    pub(crate) fn finish(
        self,
        header_crypto: Option<&crypto::HeaderKey>,
    ) -> Result<Packet, Undecoded> {
        let Self {
            plain_header,
            mut buffer,
        } = self;
        let header = match plain_header {
            ProtectedHeader::Initial(initial) => {
                return Self::finish_initial(initial, buffer, header_crypto);
            }
            ProtectedHeader::Long {
                ty,
                dst_cid,
                src_cid,
                version,
                ..
            } => Header::Long {
                ty,
                dst_cid,
                src_cid,
                number: Self::decrypt_header(&mut buffer, header_crypto)?,
                version,
            },
            ProtectedHeader::Retry {
                dst_cid,
                src_cid,
                version,
            } => Header::Retry {
                dst_cid,
                src_cid,
                version,
            },
            ProtectedHeader::Short { spin, dst_cid } => {
                let number = Self::decrypt_header(&mut buffer, header_crypto)?;
                let key_phase = buffer
                    .get_ref()
                    .first()
                    .is_some_and(|first| first & KEY_PHASE_BIT != 0);
                Header::Short {
                    spin,
                    key_phase,
                    dst_cid,
                    number,
                }
            }
            ProtectedHeader::VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            } => Header::VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            },
        };
        let (header_data, payload) = Self::split(buffer);
        Ok(Packet {
            header,
            header_data,
            payload,
        })
    }

    /// [`Self::finish`] of an Initial, whose token is cut from the header's
    /// bytes.
    fn finish_initial(
        initial: ProtectedInitialHeader,
        mut buffer: io::Cursor<BytesMut>,
        header_crypto: Option<&crypto::HeaderKey>,
    ) -> Result<Packet, Undecoded> {
        let number = Self::decrypt_header(&mut buffer, header_crypto)?;
        let (header_data, payload) = Self::split(buffer);
        Ok(Packet {
            header: Header::Initial(InitialHeader {
                dst_cid: initial.dst_cid,
                src_cid: initial.src_cid,
                token: initial.token,
                number,
                version: initial.version,
            }),
            header_data,
            payload,
        })
    }

    /// The packet's bytes cut where the reader stands: the header before,
    /// the payload after.
    fn split(buffer: io::Cursor<BytesMut>) -> (Bytes, BytesMut) {
        let position = buffer.position();
        let mut bytes = buffer.into_inner();
        let at = usize::try_from(position)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        (bytes.split_to(at).freeze(), bytes)
    }

    /// Takes the header protection off the packet `buffer` holds, its
    /// packet number at the reader's position, and reads the number.
    fn decrypt_header(
        buffer: &mut io::Cursor<BytesMut>,
        header_crypto: Option<&crypto::HeaderKey>,
    ) -> Result<PacketNumber, Undecoded> {
        let header_crypto = header_crypto.ok_or(Undecoded::InvalidHeader(
            "no header protection key for the packet's space",
        ))?;
        let number_at = usize::try_from(buffer.position()).unwrap_or(usize::MAX);
        // The sample begins four bytes after the packet number's start,
        // whatever its length (RFC 9001 section 5.4.2): the key refuses a
        // packet too short to hold it.
        let first = header_crypto
            .decrypt(number_at, buffer.get_mut())
            .map_err(|_| {
                Undecoded::InvalidHeader(
                    "the header protection did not come off: the packet is too short for its sample",
                )
            })?;
        PacketNumber::decode(PacketNumber::decode_len(first), buffer)
    }
}

/// A packet read whole but for its payload's protection: its header, the
/// header's bytes, which the payload's protection authenticates, and the
/// payload.
pub(crate) struct Packet {
    pub(crate) header: Header,
    pub(crate) header_data: Bytes,
    pub(crate) payload: BytesMut,
}

impl Packet {
    /// Whether the header's reserved bits are zero, as RFC 9000 section 17
    /// asks once its protection is off; a packet whose bits are not is a
    /// `PROTOCOL_VIOLATION`.
    pub(crate) fn reserved_bits_valid(&self) -> bool {
        let mask = match self.header {
            Header::Short { .. } => SHORT_RESERVED_BITS,
            _ => LONG_RESERVED_BITS,
        };
        self.header_data
            .first()
            .is_some_and(|first| first & mask == 0)
    }
}

/// An Initial packet read whole but for its payload's protection.
pub(crate) struct InitialPacket {
    pub(crate) header: InitialHeader,
    pub(crate) header_data: Bytes,
    pub(crate) payload: BytesMut,
}

impl From<InitialPacket> for Packet {
    fn from(x: InitialPacket) -> Self {
        Self {
            header: Header::Initial(x.header),
            header_data: x.header_data,
            payload: x.payload,
        }
    }
}

/// A packet's header, its protection off (RFC 9000 section 17).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Header {
    Initial(InitialHeader),
    Long {
        ty: LongType,
        dst_cid: ConnectionId,
        src_cid: ConnectionId,
        number: PacketNumber,
        version: u32,
    },
    Retry {
        dst_cid: ConnectionId,
        src_cid: ConnectionId,
        version: u32,
    },
    Short {
        spin: bool,
        key_phase: bool,
        dst_cid: ConnectionId,
        number: PacketNumber,
    },
    VersionNegotiate {
        random: u8,
        src_cid: ConnectionId,
        dst_cid: ConnectionId,
    },
}

impl Header {
    /// Writes the header at the end of `w`, a long header's length a
    /// placeholder of two bytes: what [`PartialEncode::finish`] needs to
    /// write the length and protect the packet once its payload is there.
    pub(crate) fn encode(&self, w: &mut Vec<u8>) -> PartialEncode {
        let start = w.len();
        match *self {
            Self::Initial(InitialHeader {
                ref dst_cid,
                ref src_cid,
                ref token,
                number,
                version,
            }) => {
                w.write(u8::from(LongHeaderType::Initial) | number.tag());
                w.write(version);
                dst_cid.encode_long(w);
                src_cid.encode_long(w);
                w.write_var(token.len() as u64);
                w.put_slice(token);
                w.write::<u16>(0); // The length, which `PartialEncode::finish` writes.
                number.encode(w);
                PartialEncode {
                    start,
                    header_len: w.len() - start,
                    pn: Some((number.len(), true)),
                }
            }
            Self::Long {
                ty,
                ref dst_cid,
                ref src_cid,
                number,
                version,
            } => {
                w.write(u8::from(LongHeaderType::Standard(ty)) | number.tag());
                w.write(version);
                dst_cid.encode_long(w);
                src_cid.encode_long(w);
                w.write::<u16>(0); // The length, which `PartialEncode::finish` writes.
                number.encode(w);
                PartialEncode {
                    start,
                    header_len: w.len() - start,
                    pn: Some((number.len(), true)),
                }
            }
            Self::Retry {
                ref dst_cid,
                ref src_cid,
                version,
            } => {
                w.write(u8::from(LongHeaderType::Retry));
                w.write(version);
                dst_cid.encode_long(w);
                src_cid.encode_long(w);
                PartialEncode {
                    start,
                    header_len: w.len() - start,
                    pn: None,
                }
            }
            Self::Short {
                spin,
                key_phase,
                ref dst_cid,
                number,
            } => {
                w.write(
                    FIXED_BIT
                        | if key_phase { KEY_PHASE_BIT } else { 0 }
                        | if spin { SPIN_BIT } else { 0 }
                        | number.tag(),
                );
                w.put_slice(dst_cid);
                number.encode(w);
                PartialEncode {
                    start,
                    header_len: w.len() - start,
                    pn: Some((number.len(), false)),
                }
            }
            Self::VersionNegotiate {
                ref random,
                ref dst_cid,
                ref src_cid,
            } => {
                w.write(0x80u8 | random);
                w.write::<u32>(0);
                dst_cid.encode_long(w);
                src_cid.encode_long(w);
                PartialEncode {
                    start,
                    header_len: w.len() - start,
                    pn: None,
                }
            }
        }
    }

    /// Whether the packet is encrypted on the wire
    pub(crate) fn is_protected(&self) -> bool {
        !matches!(*self, Self::Retry { .. } | Self::VersionNegotiate { .. })
    }

    /// The packet number, none for a Retry and a Version Negotiation.
    pub(crate) fn number(&self) -> Option<PacketNumber> {
        match *self {
            Self::Initial(InitialHeader { number, .. })
            | Self::Long { number, .. }
            | Self::Short { number, .. } => Some(number),
            Self::Retry { .. } | Self::VersionNegotiate { .. } => None,
        }
    }

    /// The packet number space the packet belongs to.
    pub(crate) fn space(&self) -> SpaceId {
        match *self {
            Self::Short { .. }
            | Self::Long {
                ty: LongType::ZeroRtt,
                ..
            } => SpaceId::Data,
            Self::Long {
                ty: LongType::Handshake,
                ..
            } => SpaceId::Handshake,
            _ => SpaceId::Initial,
        }
    }

    /// The key phase bit of a short header (RFC 9001 section 6), false for
    /// a long one.
    pub(crate) fn key_phase(&self) -> bool {
        match *self {
            Self::Short { key_phase, .. } => key_phase,
            _ => false,
        }
    }

    /// Whether the header is a short one.
    pub(crate) fn is_short(&self) -> bool {
        matches!(*self, Self::Short { .. })
    }

    /// Whether the payload of this packet contains QUIC frames
    pub(crate) fn has_frames(&self) -> bool {
        match *self {
            Self::Initial(_) | Self::Long { .. } | Self::Short { .. } => true,
            Self::Retry { .. } | Self::VersionNegotiate { .. } => false,
        }
    }
}

/// A header written but for its length, its protection not yet on: where
/// it starts in the buffer and how long it is, with what
/// [`PartialEncode::finish`] needs to finish it.
pub(crate) struct PartialEncode {
    pub(crate) start: usize,
    pub(crate) header_len: usize,
    // Packet number length, payload length needed
    pn: Option<(usize, bool)>,
}

impl PartialEncode {
    /// Finishes the packet `buffer` holds, its header at the start and its
    /// payload after: writes a long header's length, protects the payload
    /// with `crypto`'s packet key as packet number `crypto`'s number, where
    /// one is given, and the header with `header_crypto`.
    ///
    /// # Errors
    ///
    /// [`crypto::Unprotected`] where a protection could not be laid, or the
    /// packet is longer than a long header's two bytes of length can say:
    /// the packet is not to be sent.
    pub(crate) fn finish(
        self,
        buffer: &mut [u8],
        header_crypto: &crypto::HeaderKey,
        crypto: Option<(u64, &crypto::PacketKey)>,
    ) -> Result<(), crypto::Unprotected> {
        let Self { header_len, pn, .. } = self;
        let Some((number_length, write_length)) = pn else {
            return Ok(());
        };

        let number_at = header_len
            .checked_sub(number_length)
            .ok_or(crypto::Unprotected)?;
        if write_length {
            // The length counts the packet number and the payload, in a
            // variable-length integer of two bytes (RFC 9000 section 17.2).
            let length = buffer
                .len()
                .checked_sub(number_at)
                .and_then(|length| u16::try_from(length).ok())
                .filter(|length| *length < 1 << 14)
                .ok_or(crypto::Unprotected)?;
            let mut slice = number_at
                .checked_sub(2)
                .and_then(|at| buffer.get_mut(at..number_at))
                .ok_or(crypto::Unprotected)?;
            slice.put_u16(length | (0b01 << 14));
        }

        if let Some((number, crypto)) = crypto {
            crypto.encrypt(number, buffer, header_len)?;
        }
        header_crypto.encrypt(number_at, buffer)
    }
}

/// A packet's header as it is read before its protection comes off: no
/// packet number, no key phase.
#[derive(Debug, Clone)]
pub enum ProtectedHeader {
    /// An Initial packet header
    Initial(ProtectedInitialHeader),
    /// A Long packet header, as used during the handshake
    Long {
        /// Type of the Long header packet
        ty: LongType,
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
        /// Length of the packet payload
        len: u64,
        /// QUIC version
        version: u32,
    },
    /// A Retry packet header
    Retry {
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
        /// QUIC version
        version: u32,
    },
    /// A short packet header, as used during the data phase
    Short {
        /// Spin bit
        spin: bool,
        /// Destination Connection ID
        dst_cid: ConnectionId,
    },
    /// A Version Negotiation packet header
    VersionNegotiate {
        /// Random value
        random: u8,
        /// Destination Connection ID
        dst_cid: ConnectionId,
        /// Source Connection ID
        src_cid: ConnectionId,
    },
}

impl ProtectedHeader {
    /// The header, where it is an Initial's.
    fn as_initial(&self) -> Option<&ProtectedInitialHeader> {
        match self {
            Self::Initial(x) => Some(x),
            _ => None,
        }
    }

    /// The destination Connection ID of the packet
    #[must_use]
    pub fn dst_cid(&self) -> &ConnectionId {
        match self {
            Self::Initial(header) => &header.dst_cid,
            Self::Long { dst_cid, .. }
            | Self::Retry { dst_cid, .. }
            | Self::Short { dst_cid, .. }
            | Self::VersionNegotiate { dst_cid, .. } => dst_cid,
        }
    }

    /// The length a long header gives the rest of its packet, none for a
    /// header that gives none.
    fn payload_len(&self) -> Option<u64> {
        match self {
            Self::Initial(ProtectedInitialHeader { len, .. }) | Self::Long { len, .. } => {
                Some(*len)
            }
            _ => None,
        }
    }

    /// Reads a header from `buffer` as far as it can be read before its
    /// protection comes off (RFC 9000 section 17), with `cid_parser` for a
    /// short header's destination ID; see [`PartialDecode::new`] for
    /// `supported_versions` and `grease_quic_bit`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::InvalidHeader`] where the header is not RFC 9000
    /// section 17's, [`Undecoded::Short`] where the datagram ends inside
    /// it, and [`Undecoded::UnsupportedVersion`] where a long header's
    /// version is not supported.
    pub fn decode(
        buffer: &mut io::Cursor<BytesMut>,
        cid_parser: &(impl ConnectionIdParser + ?Sized),
        supported_versions: &[u32],
        grease_quic_bit: bool,
    ) -> Result<Self, Undecoded> {
        // Where the datagram ends, which a header cut short is refused at.
        let at = buffer.get_ref().len();
        let short =
            |what: &'static str| move |_: coding::UnexpectedEnd| Undecoded::Short { at, what };
        let first = buffer.get::<u8>().map_err(short("first byte"))?;
        if !grease_quic_bit && first & FIXED_BIT == 0 {
            return Err(Undecoded::InvalidHeader("the fixed bit is unset"));
        }
        if first & LONG_HEADER_FORM == 0 {
            let spin = first & SPIN_BIT != 0;

            return Ok(Self::Short {
                spin,
                dst_cid: cid_parser.parse(buffer).ok_or(Undecoded::Short {
                    at,
                    what: "destination connection ID",
                })?,
            });
        }

        let version = buffer.get::<u32>().map_err(short("version"))?;

        // A long header's ID, its length first: 20 bytes at most in
        // version 1 (RFC 9000 section 17.2).
        let mut long_cid = |what: &'static str| {
            let length = usize::from(buffer.get::<u8>().map_err(short(what))?);
            if length > MAX_CID_SIZE {
                return Err(Undecoded::InvalidHeader(
                    "a connection ID is longer than 20 bytes",
                ));
            }
            if buffer.remaining() < length {
                return Err(Undecoded::Short { at, what });
            }
            Ok(ConnectionId::from_buffer(buffer, length))
        };
        let dst_cid = long_cid("destination connection ID")?;
        let src_cid = long_cid("source connection ID")?;

        // TODO: Support long CIDs for compatibility with future QUIC versions
        if version == 0 {
            let random = first & !LONG_HEADER_FORM;
            return Ok(Self::VersionNegotiate {
                random,
                dst_cid,
                src_cid,
            });
        }

        if !supported_versions.contains(&version) {
            return Err(Undecoded::UnsupportedVersion {
                src_cid,
                dst_cid,
                version,
            });
        }

        match LongHeaderType::from_byte(first) {
            LongHeaderType::Initial => {
                let token_len = usize::try_from(buffer.get_var().map_err(short("token length"))?)
                    .ok()
                    .filter(|length| *length <= buffer.remaining())
                    .ok_or(Undecoded::Short { at, what: "token" })?;
                let token = buffer.copy_to_bytes(token_len);

                let len = buffer.get_var().map_err(short("length"))?;
                Ok(Self::Initial(ProtectedInitialHeader {
                    dst_cid,
                    src_cid,
                    token,
                    len,
                    version,
                }))
            }
            LongHeaderType::Retry => Ok(Self::Retry {
                dst_cid,
                src_cid,
                version,
            }),
            LongHeaderType::Standard(ty) => Ok(Self::Long {
                ty,
                dst_cid,
                src_cid,
                len: buffer.get_var().map_err(short("length"))?,
                version,
            }),
        }
    }
}

/// Header of an Initial packet, before decryption
#[derive(Debug, Clone)]
pub struct ProtectedInitialHeader {
    /// Destination Connection ID
    pub dst_cid: ConnectionId,
    /// Source Connection ID
    pub src_cid: ConnectionId,
    /// The token: a Retry's, or none
    pub token: Bytes,
    /// Length of the packet payload
    pub len: u64,
    /// QUIC version
    pub version: u32,
}

/// An Initial packet's header, its protection off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitialHeader {
    pub(crate) dst_cid: ConnectionId,
    pub(crate) src_cid: ConnectionId,
    pub(crate) token: Bytes,
    pub(crate) number: PacketNumber,
    pub(crate) version: u32,
}

/// A packet number as a header carries it: its low one to four bytes
/// (RFC 9000 section 17.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketNumber {
    U8(u8),
    U16(u16),
    U24(u32),
    U32(u32),
}

impl PacketNumber {
    /// The packet number `n` truncated to as few bytes as RFC 9000 section
    /// 17.1 lets a sender use, whose peer has acknowledged up to
    /// `largest_acked`: enough for twice the distance between them.
    ///
    /// Four bytes say no distance of 2^31 or more; a peer that let so many
    /// packets go unacknowledged gets four bytes still, which it cannot
    /// read back, rather than a sender that stops.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the number is truncated on purpose: a header carries its low bytes alone"
    )]
    pub(crate) fn new(n: u64, largest_acked: u64) -> Self {
        let range = n.saturating_sub(largest_acked).saturating_mul(2);
        if range < 1 << 8 {
            Self::U8(n as u8)
        } else if range < 1 << 16 {
            Self::U16(n as u16)
        } else if range < 1 << 24 {
            Self::U24((n as u32) & 0x00ff_ffff)
        } else {
            Self::U32(n as u32)
        }
    }

    /// The number of bytes the number takes, one to four.
    pub(crate) fn len(self) -> usize {
        match self {
            Self::U8(_) => 1,
            Self::U16(_) => 2,
            Self::U24(_) => 3,
            Self::U32(_) => 4,
        }
    }

    /// Writes the number at the end of `w`, big-endian.
    pub(crate) fn encode<W: BufMut>(self, w: &mut W) {
        match self {
            Self::U8(x) => w.write(x),
            Self::U16(x) => w.write(x),
            Self::U24(x) => w.put_uint(u64::from(x), 3),
            Self::U32(x) => w.write(x),
        }
    }

    /// Reads a number of `len` bytes from the front of `r`.
    ///
    /// # Errors
    ///
    /// [`Undecoded::InvalidHeader`] where `len` is not one to four, and
    /// [`Undecoded::Short`] where `r` ends first.
    pub(crate) fn decode<T: AsRef<[u8]>>(
        len: usize,
        r: &mut io::Cursor<T>,
    ) -> Result<Self, Undecoded> {
        let at = r.get_ref().as_ref().len();
        let short = |_: coding::UnexpectedEnd| Undecoded::Short {
            at,
            what: "packet number",
        };
        Ok(match len {
            1 => Self::U8(r.get().map_err(short)?),
            2 => Self::U16(r.get().map_err(short)?),
            3 => {
                if r.remaining() < 3 {
                    return Err(short(coding::UnexpectedEnd));
                }
                let mut bytes = [0; 4];
                r.copy_to_slice(&mut bytes[1..]);
                Self::U24(u32::from_be_bytes(bytes))
            }
            4 => Self::U32(r.get().map_err(short)?),
            _ => {
                return Err(Undecoded::InvalidHeader(
                    "a packet number is one to four bytes long",
                ));
            }
        })
    }

    /// The length of the packet number a header's first byte, its
    /// protection off, gives: its two low bits, plus one.
    pub(crate) fn decode_len(tag: u8) -> usize {
        1 + usize::from(tag & 0x03)
    }

    /// The two low bits of a header's first byte that say the number's
    /// length.
    fn tag(self) -> u8 {
        match self {
            Self::U8(_) => 0b00,
            Self::U16(_) => 0b01,
            Self::U24(_) => 0b10,
            Self::U32(_) => 0b11,
        }
    }

    /// The whole packet number the truncated one stands for, the next a
    /// receiver expects being `expected`: the one closest to it (RFC 9000
    /// appendix A.3).
    pub(crate) fn expand(self, expected: u64) -> u64 {
        let truncated = match self {
            Self::U8(x) => u64::from(x),
            Self::U16(x) => u64::from(x),
            Self::U24(x) | Self::U32(x) => u64::from(x),
        };
        let nbits = self.len() * 8;
        let win = 1 << nbits;
        let hwin = win / 2;
        let mask = win - 1;
        // The incoming packet number should be greater than expected - hwin and less than or equal
        // to expected + hwin
        //
        // This means we can't just strip the trailing bits from expected and add the truncated
        // because that might yield a value outside the window.
        //
        // The following code calculates a candidate value and makes sure it's within the packet
        // number window, and below 2^62, as no packet number reaches.
        let candidate = (expected & !mask) | truncated;
        if expected.checked_sub(hwin).is_some_and(|x| candidate <= x) && candidate < (1 << 62) - win
        {
            candidate + win
        } else if candidate > expected + hwin && candidate >= win {
            candidate - win
        } else {
            candidate
        }
    }
}

/// A [`ConnectionIdParser`] for connection IDs of one length.
#[derive(Debug)]
pub struct FixedLengthConnectionIdParser {
    expected_len: usize,
}

impl FixedLengthConnectionIdParser {
    /// The parser of IDs `expected_len` bytes long, at most 20.
    #[must_use]
    pub fn new(expected_len: usize) -> Self {
        Self { expected_len }
    }
}

impl ConnectionIdParser for FixedLengthConnectionIdParser {
    fn parse(&self, buffer: &mut dyn Buf) -> Option<ConnectionId> {
        (buffer.remaining() >= self.expected_len)
            .then(|| ConnectionId::from_buffer(buffer, self.expected_len))
    }
}

/// The reader of the destination ID of a short header, which carries no
/// length: the end that chose its IDs knows it.
pub trait ConnectionIdParser {
    /// Reads a connection ID from the front of `buffer`, or none where
    /// `buffer` ends before one does.
    fn parse(&self, buffer: &mut dyn Buf) -> Option<ConnectionId>;
}

/// Long packet type including non-uniform cases
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LongHeaderType {
    Initial,
    Retry,
    Standard(LongType),
}

impl LongHeaderType {
    /// The type a long header's first byte gives, in its bits 0x30 (RFC
    /// 9000 section 17.2).
    fn from_byte(b: u8) -> Self {
        match (b >> 4) & 0b11 {
            0b00 => Self::Initial,
            0b01 => Self::Standard(LongType::ZeroRtt),
            0b10 => Self::Standard(LongType::Handshake),
            _ => Self::Retry,
        }
    }
}

impl From<LongHeaderType> for u8 {
    fn from(ty: LongHeaderType) -> Self {
        match ty {
            LongHeaderType::Initial => LONG_HEADER_FORM | FIXED_BIT,
            LongHeaderType::Standard(LongType::ZeroRtt) => {
                LONG_HEADER_FORM | FIXED_BIT | (0x1 << 4)
            }
            LongHeaderType::Standard(LongType::Handshake) => {
                LONG_HEADER_FORM | FIXED_BIT | (0x2 << 4)
            }
            LongHeaderType::Retry => LONG_HEADER_FORM | FIXED_BIT | (0x3 << 4),
        }
    }
}

/// Long packet types with uniform header structure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongType {
    /// Handshake packet
    Handshake,
    /// 0-RTT packet
    ZeroRtt,
}

atomos_error::error! {
    /// A packet whose header could not be read: it is dropped (RFC 9000
    /// section 12.2).
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Undecoded {
        /// Packet uses a QUIC version that is not supported
        #[error("the packet's QUIC version 0x{version:08x} is not one this endpoint speaks")]
        UnsupportedVersion {
            /// Source Connection ID
            src_cid: ConnectionId,
            /// Destination Connection ID
            dst_cid: ConnectionId,
            /// The version that was unsupported
            version: u32,
        },
        /// The packet header is invalid
        #[error("the packet's header breaks RFC 9000 section 17: {0}")]
        InvalidHeader(&'static str),
        /// The datagram ends inside a packet's header, or before the payload
        /// its header gives a length.
        #[error("the datagram ends {at} bytes into a packet, inside its {what}")]
        Short {
            /// Where the datagram ends, counted from the packet's first byte:
            /// the datagram's length for its first packet.
            at: usize,
            /// The field of the packet it ends inside.
            what: &'static str,
        },
    }
}

/// The bit of a first byte that says a header is long (RFC 9000 section
/// 17.2).
pub(crate) const LONG_HEADER_FORM: u8 = 0x80;
/// The bit of a first byte that is set in every packet but where the peer
/// greases it (RFC 9000 section 17.2, RFC 9287).
pub(crate) const FIXED_BIT: u8 = 0x40;
/// The latency spin bit of a short header (RFC 9000 section 17.4).
pub(crate) const SPIN_BIT: u8 = 0x20;
const SHORT_RESERVED_BITS: u8 = 0x18;
const LONG_RESERVED_BITS: u8 = 0x0c;
const KEY_PHASE_BIT: u8 = 0x04;

/// Packet number space identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SpaceId {
    /// Unprotected packets, used to bootstrap the handshake
    Initial = 0,
    /// The handshake's packets after the Initials
    Handshake = 1,
    /// Application data space, used for 0-RTT and post-handshake/1-RTT packets
    Data = 2,
}

impl SpaceId {
    /// The three spaces, in the order a connection goes through them.
    pub fn iter() -> impl Iterator<Item = Self> {
        [Self::Initial, Self::Handshake, Self::Data].into_iter()
    }
}

#[cfg(test)]
mod tests;
