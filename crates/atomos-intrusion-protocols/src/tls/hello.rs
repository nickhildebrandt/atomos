// SPDX-License-Identifier: Apache-2.0

//! The handshake messages a TLS observer reads (RFC 9846 section 4, RFC
//! 5246 section 7.4): a client's and a server's hello, with every
//! extension kept in its order, and the certificates of TLS 1.2's
//! `Certificate` message, each the DER bytes it is.
//!
//! A message here is a whole handshake message's body, its four bytes of
//! type and length taken off by the [`super::Observer`]. Every reader is
//! total: it ends in a value or a [`Malformed`] naming the field that broke,
//! never in a panic, and nothing is believed of a length it says.

/// A TLS extension's type: the server's name (RFC 6066 section 3).
pub const SERVER_NAME: u16 = 0;
/// A TLS extension's type: the groups a client supports (RFC 9846 section
/// 4.3.7; `elliptic_curves` in RFC 4492).
pub const SUPPORTED_GROUPS: u16 = 10;
/// A TLS extension's type: the point formats of RFC 4492 section 5.1.2.
pub const POINT_FORMATS: u16 = 11;
/// A TLS extension's type: the signature algorithms (RFC 9846 section
/// 4.3.3).
pub const SIGNATURE_ALGORITHMS: u16 = 13;
/// A TLS extension's type: application-layer protocol negotiation (RFC
/// 7301).
pub const ALPN: u16 = 16;
/// A TLS extension's type: the versions a client offers, or the one a
/// server chose (RFC 9846 section 4.3.1).
pub const SUPPORTED_VERSIONS: u16 = 43;

/// A TLS extension's type: the early data a client of TLS 1.3 sends before
/// its handshake ended (RFC 9846 section 4.3.10).
pub const EARLY_DATA: u16 = 42;

/// The protocol number of TLS 1.3 (RFC 9846 section 4.3.1).
pub const TLS_1_3: u16 = 0x0304;

/// The random bytes that make a server's hello a `HelloRetryRequest`: the
/// SHA-256 of `"HelloRetryRequest"` (RFC 9846 section 4.2.3).
pub const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

atomos_error::error! {
    /// Why a handshake message is none: the field that broke, by its name in
    /// the RFC.
    #[error("a {field} that runs past its message or holds what it may not")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Malformed {
        /// The field, as RFC 9846 names it.
        pub field: &'static str,
    }
}

/// One extension of a hello, its data as it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    /// Its type.
    pub kind: u16,
    /// Its data.
    pub data: Vec<u8>,
}

/// A client's hello (RFC 9846 section 4.2.2; RFC 5246 section 7.4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// `legacy_version`: the version a client of TLS 1.2 or older asks
    /// for, and `0x0303` from one of TLS 1.3.
    pub legacy_version: u16,
    /// Its random bytes.
    pub random: [u8; 32],
    /// `legacy_session_id`.
    pub session: Vec<u8>,
    /// The cipher suites offered, in their order.
    pub ciphers: Vec<u16>,
    /// The compression methods offered.
    pub compressions: Vec<u8>,
    /// The extensions, in their order.
    pub extensions: Vec<Extension>,
}

/// A server's hello (RFC 9846 section 4.2.3; RFC 5246 section 7.4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerHello {
    /// `legacy_version`.
    pub legacy_version: u16,
    /// Its random bytes.
    pub random: [u8; 32],
    /// `legacy_session_id_echo`.
    pub session: Vec<u8>,
    /// The cipher suite chosen.
    pub cipher: u16,
    /// The compression method chosen.
    pub compression: u8,
    /// The extensions, in their order.
    pub extensions: Vec<Extension>,
}

/// Whether `value` is one of the sixteen values RFC 8701 reserves to
/// grease a peer's handling of what it does not know: `0x?a?a`, both bytes
/// alike.
#[must_use]
pub const fn grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

/// A cursor over a message's bytes, every read held to what is left.
struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, length: usize, field: &'static str) -> Result<&'a [u8], Malformed> {
        if length > self.rest.len() {
            return Err(Malformed { field });
        }
        let (taken, rest) = self.rest.split_at(length);
        self.rest = rest;
        Ok(taken)
    }

    fn byte(&mut self, field: &'static str) -> Result<u8, Malformed> {
        Ok(self.bytes(1, field)?[0])
    }

    fn two(&mut self, field: &'static str) -> Result<u16, Malformed> {
        let bytes = self.bytes(2, field)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn three(&mut self, field: &'static str) -> Result<usize, Malformed> {
        let bytes = self.bytes(3, field)?;
        Ok(usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]))
    }

    /// A vector of bytes behind a length of one byte.
    fn short(&mut self, field: &'static str) -> Result<&'a [u8], Malformed> {
        let length = self.byte(field)?;
        self.bytes(usize::from(length), field)
    }

    /// A vector of bytes behind a length of two bytes.
    fn long(&mut self, field: &'static str) -> Result<&'a [u8], Malformed> {
        let length = self.two(field)?;
        self.bytes(usize::from(length), field)
    }

    fn random(&mut self) -> Result<[u8; 32], Malformed> {
        let mut random = [0; 32];
        random.copy_from_slice(self.bytes(32, "random")?);
        Ok(random)
    }

    fn ended(&self) -> bool {
        self.rest.is_empty()
    }
}

/// The values of two bytes each that `bytes` holds, which must be an even
/// number of them.
fn pairs(bytes: &[u8], field: &'static str) -> Result<Vec<u16>, Malformed> {
    let (pairs, odd) = bytes.as_chunks::<2>();
    if !odd.is_empty() {
        return Err(Malformed { field });
    }
    Ok(pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect())
}

/// The extensions after a hello's fixed fields, none where the message ends
/// before them (a hello of TLS 1.0 may have none at all).
fn extensions(cursor: &mut Cursor<'_>) -> Result<Vec<Extension>, Malformed> {
    if cursor.ended() {
        return Ok(Vec::new());
    }
    let mut list = Cursor {
        rest: cursor.long("extensions")?,
    };
    if !cursor.ended() {
        return Err(Malformed {
            field: "extensions",
        });
    }
    let mut extensions = Vec::with_capacity(entries(list.rest, 2, 2));
    while !list.ended() {
        let kind = list.two("extension_type")?;
        let data = list.long("extension_data")?.to_vec();
        extensions.push(Extension { kind, data });
    }
    Ok(extensions)
}

/// The most a hello read from a message of `length` bytes holds, by
/// [`ClientHello::held`]'s and [`ServerHello::held`]'s count: its fields'
/// bytes, each cipher suite's two bytes kept in two, and an extension's
/// place for every four bytes, its list made the size it ends.
#[must_use]
pub fn most_held(length: usize) -> usize {
    2 * length + (length / 4 + 1) * std::mem::size_of::<Extension>()
}

/// The most the certificates read from a message of `length` bytes hold:
/// their bytes, and a place for each entry of the list, of three bytes at
/// least -- one of none is counted before it is refused --, the list made
/// the size it ends.
#[must_use]
pub fn most_listed(length: usize) -> usize {
    length + (length / 3 + 1) * std::mem::size_of::<Vec<u8>>()
}

/// How many whole entries `list` holds, each a type of `kind` bytes, a
/// length of `width` bytes and as many bytes as it says: counted before
/// any is kept, so that the list they are kept in is made the size it
/// ends and never grown past it.
pub(crate) fn entries(mut list: &[u8], kind: usize, width: usize) -> usize {
    let mut whole = 0;
    while let Some(header) = list.get(..kind + width) {
        let length = header
            .iter()
            .skip(kind)
            .fold(0, |length, &byte| length << 8 | usize::from(byte));
        let Some(rest) = list.get(kind + width + length..) else {
            break;
        };
        list = rest;
        whole += 1;
    }
    whole
}

/// The client's hello `body` is.
///
/// # Errors
///
/// [`Malformed`] for a field that runs past the message, an odd number of
/// bytes in the cipher suites, and bytes after the extensions.
pub fn read_client_hello(body: &[u8]) -> Result<ClientHello, Malformed> {
    let mut cursor = Cursor { rest: body };
    let legacy_version = cursor.two("legacy_version")?;
    let random = cursor.random()?;
    let session = cursor.short("legacy_session_id")?.to_vec();
    let ciphers = pairs(cursor.long("cipher_suites")?, "cipher_suites")?;
    let compressions = cursor.short("legacy_compression_methods")?.to_vec();
    let extensions = extensions(&mut cursor)?;
    Ok(ClientHello {
        legacy_version,
        random,
        session,
        ciphers,
        compressions,
        extensions,
    })
}

/// The server's hello `body` is.
///
/// # Errors
///
/// [`Malformed`] for a field that runs past the message and bytes after
/// the extensions.
pub fn read_server_hello(body: &[u8]) -> Result<ServerHello, Malformed> {
    let mut cursor = Cursor { rest: body };
    let legacy_version = cursor.two("legacy_version")?;
    let random = cursor.random()?;
    let session = cursor.short("legacy_session_id_echo")?.to_vec();
    let cipher = cursor.two("cipher_suite")?;
    let compression = cursor.byte("legacy_compression_method")?;
    let extensions = extensions(&mut cursor)?;
    Ok(ServerHello {
        legacy_version,
        random,
        session,
        cipher,
        compression,
        extensions,
    })
}

/// The certificates of TLS 1.2's `Certificate` message (RFC 5246 section
/// 7.4.2), each its DER bytes, the sender's own first.
///
/// # Errors
///
/// [`Malformed`] for a length that runs past the message, an empty
/// certificate, and bytes after the list.
pub fn read_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    let mut cursor = Cursor { rest: body };
    let length = cursor.three("certificate_list")?;
    let mut list = Cursor {
        rest: cursor.bytes(length, "certificate_list")?,
    };
    if !cursor.ended() {
        return Err(Malformed {
            field: "certificate_list",
        });
    }
    let mut certificates = Vec::with_capacity(entries(list.rest, 0, 3));
    while !list.ended() {
        let length = list.three("ASN.1Cert")?;
        if length == 0 {
            return Err(Malformed { field: "ASN.1Cert" });
        }
        certificates.push(list.bytes(length, "ASN.1Cert")?.to_vec());
    }
    Ok(certificates)
}

/// The data of the first extension of `kind` among `extensions`.
fn extension(extensions: &[Extension], kind: u16) -> Option<&[u8]> {
    extensions
        .iter()
        .find(|extension| extension.kind == kind)
        .map(|extension| extension.data.as_slice())
}

/// The bytes `extensions`, of room for `capacity` of them, hold: their
/// data's and their own.
fn extensions_held(extensions: &[Extension], capacity: usize) -> usize {
    capacity * std::mem::size_of::<Extension>()
        + extensions
            .iter()
            .map(|extension| extension.data.capacity())
            .sum::<usize>()
}

impl ClientHello {
    /// The bytes it holds beyond its own size: what keeping it costs.
    #[must_use]
    pub fn held(&self) -> usize {
        self.session.capacity()
            + self.ciphers.capacity() * 2
            + self.compressions.capacity()
            + extensions_held(&self.extensions, self.extensions.capacity())
    }

    /// The data of its first extension of `kind`.
    #[must_use]
    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
        extension(&self.extensions, kind)
    }

    /// The host name it asks for (RFC 6066 section 3): the first name of
    /// type `host_name`, as its bytes came. None where it names none or its
    /// list is malformed.
    #[must_use]
    pub fn server_name(&self) -> Option<&[u8]> {
        let mut data = Cursor {
            rest: self.extension(SERVER_NAME)?,
        };
        let mut list = Cursor {
            rest: data.long("server_name_list").ok()?,
        };
        while !list.ended() {
            let kind = list.byte("name_type").ok()?;
            let name = list.long("host_name").ok()?;
            if kind == 0 {
                return Some(name);
            }
        }
        None
    }

    /// The protocols it offers by ALPN (RFC 7301 section 3.1), in their
    /// order; none where it offers none or its list is malformed.
    #[must_use]
    pub fn protocols(&self) -> Vec<&[u8]> {
        let Some(data) = self.extension(ALPN) else {
            return Vec::new();
        };
        let mut data = Cursor { rest: data };
        let Ok(list) = data.long("protocol_name_list") else {
            return Vec::new();
        };
        let mut list = Cursor { rest: list };
        let mut protocols = Vec::new();
        while !list.ended() {
            match list.short("ProtocolName") {
                Ok(name) => protocols.push(name),
                Err(_) => return Vec::new(),
            }
        }
        protocols
    }

    /// The versions it offers in `supported_versions` (RFC 9846 section
    /// 4.3.1), in their order; none where it sends no such extension or a
    /// malformed one.
    #[must_use]
    pub fn versions(&self) -> Vec<u16> {
        self.extension(SUPPORTED_VERSIONS)
            .and_then(|data| {
                let mut data = Cursor { rest: data };
                pairs(data.short("versions").ok()?, "versions").ok()
            })
            .unwrap_or_default()
    }

    /// The groups it supports (RFC 9846 section 4.3.7), in their order.
    #[must_use]
    pub fn groups(&self) -> Vec<u16> {
        self.extension(SUPPORTED_GROUPS)
            .and_then(|data| {
                let mut data = Cursor { rest: data };
                pairs(data.long("named_group_list").ok()?, "named_group_list").ok()
            })
            .unwrap_or_default()
    }

    /// The point formats it supports (RFC 4492 section 5.1.2), in their
    /// order.
    #[must_use]
    pub fn point_formats(&self) -> Vec<u8> {
        self.extension(POINT_FORMATS)
            .and_then(|data| {
                let mut data = Cursor { rest: data };
                data.short("ec_point_format_list").ok().map(<[u8]>::to_vec)
            })
            .unwrap_or_default()
    }

    /// The signature algorithms it supports (RFC 9846 section 4.3.3), in
    /// their order.
    #[must_use]
    pub fn signature_algorithms(&self) -> Vec<u16> {
        self.extension(SIGNATURE_ALGORITHMS)
            .and_then(|data| {
                let mut data = Cursor { rest: data };
                pairs(
                    data.long("supported_signature_algorithms").ok()?,
                    "supported_signature_algorithms",
                )
                .ok()
            })
            .unwrap_or_default()
    }

    /// Whether an extension's type comes twice, which RFC 9846 section 4.3
    /// forbids.
    #[must_use]
    pub fn repeats_an_extension(&self) -> bool {
        repeats(&self.extensions)
    }
}

impl ServerHello {
    /// The bytes it holds beyond its own size: what keeping it costs.
    #[must_use]
    pub fn held(&self) -> usize {
        self.session.capacity() + extensions_held(&self.extensions, self.extensions.capacity())
    }

    /// Whether it is a `HelloRetryRequest`, which asks the client for
    /// another hello and chooses nothing yet (RFC 9846 section 4.2.4).
    #[must_use]
    pub fn retries(&self) -> bool {
        self.random == RETRY
    }

    /// The data of its first extension of `kind`.
    #[must_use]
    pub fn extension(&self, kind: u16) -> Option<&[u8]> {
        extension(&self.extensions, kind)
    }

    /// The version it chose: `supported_versions`'s where it sends the
    /// extension (TLS 1.3, RFC 9846 section 4.3.1), else its
    /// `legacy_version`.
    #[must_use]
    pub fn chosen_version(&self) -> u16 {
        self.extension(SUPPORTED_VERSIONS)
            .and_then(|data| <[u8; 2]>::try_from(data).ok())
            .map_or(self.legacy_version, u16::from_be_bytes)
    }

    /// Whether an extension's type comes twice.
    #[must_use]
    pub fn repeats_an_extension(&self) -> bool {
        repeats(&self.extensions)
    }
}

/// Whether two of `extensions` are of one type: each type marked in a
/// set of all 65,536, so that a hello of thousands of extensions costs
/// their number, not its square.
fn repeats(extensions: &[Extension]) -> bool {
    let mut seen = [0_u64; 1 << 10];
    extensions.iter().any(|extension| {
        let (word, bit) = (usize::from(extension.kind >> 6), extension.kind & 63);
        let before = seen[word] >> bit & 1 == 1;
        seen[word] |= 1 << bit;
        before
    })
}
