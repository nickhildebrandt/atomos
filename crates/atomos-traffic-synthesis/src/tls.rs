// SPDX-License-Identifier: Apache-2.0

//! TLS's handshake as a flow carries it, in the clear: a client's
//! `ClientHello` (RFC 8446 section 4.1.2, the form TLS 1.2 reads too, RFC
//! 5246 section 7.4.1.2) with the name of the server it asks for (RFC 6066
//! section 3) and the protocols it offers (RFC 7301); a server's
//! `ServerHello`, its certificates and its `ServerHelloDone` as TLS 1.2 sends
//! them (RFC 5246 sections 7.4.1.3, 7.4.2 and 7.4.5); and the records they
//! are cut into (RFC 5246 section 6.2.1) -- what an intrusion detection
//! engine reads a server's name, a protocol and a certificate's subject
//! from. A server's certificate is made from a seed by
//! `atomos-cryptography`, so that the same seed makes the same bytes.
//!
//! No key is agreed and nothing is encrypted: the messages are those an
//! engine reads before a connection's secrets take over, written as the
//! RFCs lay them out, each length in the bytes its field has -- a length
//! longer than its field is cut, as a forged one would be.

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{
    AlternativeName, ExtendedKeyUsage, Issuer, Request, Role, Serial, issue,
};
use atomos_cryptography::key::PrivateKey;

/// The record's content type of handshake messages (RFC 5246 section
/// 6.2.1).
pub const HANDSHAKE: u8 = 22;

/// TLS 1.0's version, what a `ClientHello`'s record says (RFC 8446 section
/// 5.1).
pub const TLS_1_0: u16 = 0x0301;

/// TLS 1.2's version (RFC 5246 appendix A.1), the legacy version of every
/// hello since (RFC 8446 section 4.1.2).
pub const TLS_1_2: u16 = 0x0303;

/// TLS 1.3's version (RFC 8446 section 4.2.1).
pub const TLS_1_3: u16 = 0x0304;

/// The most bytes a record's fragment holds: 2^14 (RFC 5246 section
/// 6.2.1).
pub const LARGEST_FRAGMENT: usize = 1 << 14;

/// The handshake type of a `ClientHello`.
pub const CLIENT_HELLO: u8 = 1;

/// The handshake type of a `ServerHello`.
pub const SERVER_HELLO: u8 = 2;

/// The handshake type of a Certificate.
pub const CERTIFICATE: u8 = 11;

/// The handshake type of a `ServerHelloDone`.
pub const SERVER_HELLO_DONE: u8 = 14;

/// The extension `server_name` (RFC 6066 section 3).
pub const SERVER_NAME: u16 = 0;

/// The extension `supported_groups` (RFC 8446 section 4.2.7).
pub const SUPPORTED_GROUPS: u16 = 10;

/// The extension `signature_algorithms` (RFC 8446 section 4.2.3).
pub const SIGNATURE_ALGORITHMS: u16 = 13;

/// The extension `application_layer_protocol_negotiation` (RFC 7301
/// section 3.1).
pub const PROTOCOLS: u16 = 16;

/// The extension `supported_versions` (RFC 8446 section 4.2.1).
pub const SUPPORTED_VERSIONS: u16 = 43;

/// The group x25519 (RFC 8446 section 4.2.7).
const X25519: u16 = 0x001d;

/// The signature schemes offered: ed25519 and `ecdsa_secp256r1_sha256` (RFC
/// 8446 section 4.2.3).
const SIGNATURE_SCHEMES: [u16; 2] = [0x0807, 0x0403];

/// The seconds a certificate is valid for: 365 days.
const VALIDITY: i64 = 365 * 86_400;

/// A client's `ClientHello` as a case asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientHello {
    /// The client's random.
    pub random: [u8; 32],
    /// The legacy session id, at most 32 bytes.
    pub session: Vec<u8>,
    /// The cipher suites offered, in order of preference.
    pub ciphers: Vec<u16>,
    /// The name of the server asked for (RFC 6066 section 3); none where
    /// it says none.
    pub server_name: Option<Vec<u8>>,
    /// The protocols offered (RFC 7301); no extension where empty.
    pub protocols: Vec<Vec<u8>>,
    /// The versions offered (RFC 8446 section 4.2.1); no extension where
    /// empty, as a client of TLS 1.2 alone sends it.
    pub versions: Vec<u16>,
}

impl ClientHello {
    /// The hello a browser sends of `random`, asking for `server_name`:
    /// the cipher suites `TLS_AES_128_GCM_SHA256`,
    /// `TLS_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`
    /// and `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`; the protocols `h2` and
    /// `http/1.1`; TLS 1.3 and 1.2; and a session id of the random's bytes
    /// reversed, as TLS 1.3's middlebox compatibility mode sends one of 32
    /// bytes (RFC 8446 appendix D.4).
    #[must_use]
    pub fn new(random: [u8; 32], server_name: Option<&[u8]>) -> Self {
        let mut session = random.to_vec();
        session.reverse();
        Self {
            random,
            session,
            ciphers: vec![0x1301, 0x1302, 0xc02b, 0xc02f],
            server_name: server_name.map(<[u8]>::to_vec),
            protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            versions: vec![TLS_1_3, TLS_1_2],
        }
    }

    /// The `ClientHello` handshake message (RFC 8446 section 4.1.2): its
    /// type and length, the legacy version [`TLS_1_2`], the random, the
    /// session id, the cipher suites, the one compression method `null`,
    /// and the extensions in this order -- `server_name` where a name is
    /// asked for, `supported_groups` of x25519, `signature_algorithms` of
    /// ed25519 and `ecdsa_secp256r1_sha256`, the protocols where some are
    /// offered, `supported_versions` where some are.
    #[must_use]
    pub fn handshake(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(256);
        body.extend_from_slice(&TLS_1_2.to_be_bytes());
        body.extend_from_slice(&self.random);
        vector8(&mut body, &self.session);
        let ciphers: Vec<u8> = self
            .ciphers
            .iter()
            .flat_map(|cipher| cipher.to_be_bytes())
            .collect();
        vector16(&mut body, &ciphers);
        vector8(&mut body, &[0]);
        let mut extensions = Vec::new();
        if let Some(server_name) = &self.server_name {
            // A ServerNameList of one entry: the host_name type, nought,
            // and the name.
            let mut entry = vec![0];
            vector16(&mut entry, server_name);
            let mut list = Vec::new();
            vector16(&mut list, &entry);
            extension(&mut extensions, SERVER_NAME, &list);
        }
        let mut groups = Vec::new();
        vector16(&mut groups, &X25519.to_be_bytes());
        extension(&mut extensions, SUPPORTED_GROUPS, &groups);
        let schemes: Vec<u8> = SIGNATURE_SCHEMES
            .iter()
            .flat_map(|scheme| scheme.to_be_bytes())
            .collect();
        let mut algorithms = Vec::new();
        vector16(&mut algorithms, &schemes);
        extension(&mut extensions, SIGNATURE_ALGORITHMS, &algorithms);
        if !self.protocols.is_empty() {
            let mut names = Vec::new();
            for protocol in &self.protocols {
                vector8(&mut names, protocol);
            }
            let mut list = Vec::new();
            vector16(&mut list, &names);
            extension(&mut extensions, PROTOCOLS, &list);
        }
        if !self.versions.is_empty() {
            let versions: Vec<u8> = self
                .versions
                .iter()
                .flat_map(|version| version.to_be_bytes())
                .collect();
            let mut list = Vec::new();
            vector8(&mut list, &versions);
            extension(&mut extensions, SUPPORTED_VERSIONS, &list);
        }
        vector16(&mut body, &extensions);
        message(CLIENT_HELLO, &body)
    }
}

/// A server's `ServerHello` as a case asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ServerHello {
    /// The server's random.
    pub random: [u8; 32],
    /// The cipher suite chosen.
    pub cipher: u16,
    /// The session id: the client's echoed.
    pub session: Vec<u8>,
}

impl ServerHello {
    /// The `ServerHello` handshake message of TLS 1.2 (RFC 5246 section
    /// 7.4.1.3): its type and length, the version [`TLS_1_2`], the random,
    /// the session id, the cipher suite, the compression method `null`,
    /// and no extensions -- its certificates follow it in the clear.
    #[must_use]
    pub fn handshake(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(72);
        body.extend_from_slice(&TLS_1_2.to_be_bytes());
        body.extend_from_slice(&self.random);
        vector8(&mut body, &self.session);
        body.extend_from_slice(&self.cipher.to_be_bytes());
        body.push(0);
        message(SERVER_HELLO, &body)
    }
}

/// The Certificate handshake message of TLS 1.2 (RFC 5246 section 7.4.2):
/// the list of `chain`'s certificates, each its DER after three bytes of
/// its length, the server's own first.
#[must_use]
pub fn certificates(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for certificate in chain {
        vector24(&mut list, certificate);
    }
    let mut body = Vec::with_capacity(list.len() + 3);
    vector24(&mut body, &list);
    message(CERTIFICATE, &body)
}

/// The `ServerHelloDone` handshake message (RFC 5246 section 7.4.5): its
/// type and a length of nought.
#[must_use]
pub fn server_hello_done() -> Vec<u8> {
    message(SERVER_HELLO_DONE, &[])
}

/// `bytes` in records of `content_type` and `version` (RFC 5246 section
/// 6.2.1), cut where `sizes` say: a record of each size, in order, and a
/// last of what is left -- no sizes, one record of the whole -- a size
/// past the end cut to it, a record of nought bytes skipped
/// (RFC 8446 section 5.1 forbids an empty handshake fragment), and a piece
/// longer than [`LARGEST_FRAGMENT`] cut further into records of it. Each
/// record is its type, its version, two bytes of its fragment's length
/// and the fragment.
#[must_use]
pub fn records(content_type: u8, version: u16, bytes: &[u8], sizes: &[usize]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 5 * (sizes.len() + 1));
    for piece in crate::cut(bytes, sizes) {
        for fragment in piece.chunks(LARGEST_FRAGMENT) {
            out.push(content_type);
            out.extend_from_slice(&version.to_be_bytes());
            vector16(&mut out, fragment);
        }
    }
    out
}

/// The DER of a server's certificate made from `seed`: signed by its own
/// Ed25519 key, the one `seed` makes, for `subject`, its common name, and
/// `names`, its `subjectAltName`; serial 1, valid from
/// [`crate::capture::EPOCH`] for 365 days, a leaf's key usage and a
/// server's extended key usage. The same seed makes the same bytes, since
/// an Ed25519 signature is made from its key and message alone (RFC 8032
/// section 5.1.6).
///
/// # Errors
///
/// [`Refused`] where `atomos-cryptography` would not make it: a subject
/// or a name it cannot write.
pub fn certificate(subject: &str, names: &[&str], seed: [u8; 32]) -> Result<Vec<u8>, Refused> {
    let key = PrivateKey::ed25519_from_seed(&seed)?;
    let from = i64::from(crate::capture::EPOCH);
    let names: Vec<AlternativeName<'_>> = names.iter().copied().map(AlternativeName::Dns).collect();
    let request = Request {
        subject: Some(subject),
        serial: Serial::Fixed(1),
        from,
        until: from + VALIDITY,
        role: Role::Leaf,
        usage: Some(ExtendedKeyUsage::Server),
        names: &names,
        permitted: None,
    };
    issue(&request, &key.public()?, Issuer::Itself(&key))?.der()
}

/// The handshake message of `kind` around `body` (RFC 5246 section 7.4):
/// its type, three bytes of the body's length, the body.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(kind);
    vector24(&mut out, body);
    out
}

/// The extension of `kind` around `data`, written after `out`: its type
/// and two bytes of its data's length (RFC 8446 section 4.2).
fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    vector16(out, data);
}

/// `bytes` after one byte of their length, written after `out`.
fn vector8(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(bytes);
}

/// `bytes` after two bytes of their length, written after `out`.
fn vector16(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u16::try_from(bytes.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// `bytes` after three bytes of their length, written after `out`.
fn vector24(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len())
        .unwrap_or(u32::MAX)
        .min(0x00ff_ffff);
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    //! Handshake messages and records taken apart as the RFCs lay them
    //! out, and certificates read back by `atomos-cryptography`.

    use atomos_cryptography::certificate::Certificate;
    use proptest::prelude::*;

    use super::{
        ClientHello, HANDSHAKE, ServerHello, TLS_1_0, TLS_1_2, TLS_1_3, certificate, certificates,
        records, server_hello_done,
    };
    use crate::capture::EPOCH;

    /// A reader of a message's fields, from its start on.
    struct Fields<'bytes> {
        bytes: &'bytes [u8],
        at: usize,
    }

    impl<'bytes> Fields<'bytes> {
        /// The next `count` bytes.
        fn take(&mut self, count: usize) -> &'bytes [u8] {
            let taken = &self.bytes[self.at..self.at + count];
            self.at += count;
            taken
        }

        /// The next number of `width` bytes, most significant first.
        fn number(&mut self, width: usize) -> usize {
            self.take(width)
                .iter()
                .fold(0, |number, &byte| (number << 8) | usize::from(byte))
        }

        /// The next vector of a length of `width` bytes.
        fn vector(&mut self, width: usize) -> &'bytes [u8] {
            let length = self.number(width);
            self.take(length)
        }

        /// Whether every byte was read.
        fn done(&self) -> bool {
            self.at == self.bytes.len()
        }
    }

    /// The fields of `bytes`, from their start.
    fn fields(bytes: &[u8]) -> Fields<'_> {
        Fields { bytes, at: 0 }
    }

    /// A handshake message's type and body, its length checked.
    fn handshake(bytes: &[u8]) -> (u8, &[u8]) {
        let mut message = fields(bytes);
        let kind = message.number(1);
        let body = message.vector(3);
        assert!(message.done(), "the length covers the message");
        (u8::try_from(kind).expect("a byte"), body)
    }

    /// Each extension's type and data, in order, the list's length checked.
    fn extensions(bytes: &[u8]) -> Vec<(usize, &[u8])> {
        let mut list = fields(bytes);
        let mut found = Vec::new();
        while !list.done() {
            let kind = list.number(2);
            found.push((kind, list.vector(2)));
        }
        found
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 8446 section 4.1.2's `ClientHello`: `legacy_version`, random,
    /// `legacy_session_id`, `cipher_suites`, `legacy_compression_methods`,
    /// extensions; RFC 6066 section 3's `ServerNameList`; RFC 7301 section
    /// 3.1's `ProtocolNameList`; RFC 8446 sections 4.2.1, 4.2.3 and 4.2.7).
    #[test]
    fn a_client_hello_is_laid_out_as_the_rfcs_say() {
        let random: [u8; 32] = std::array::from_fn(|place| u8::try_from(place).expect("small"));
        let bytes = ClientHello::new(random, Some(&b"www.example.test"[..])).handshake();
        assert_eq!(bytes[0], 1);
        let length =
            (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
        assert_eq!(length, bytes.len() - 4);
        assert_eq!(bytes[4..6], [0x03, 0x03]);
        assert_eq!(bytes[6..38], random);
        let (kind, body) = handshake(&bytes);
        assert_eq!(kind, 1);
        let mut hello = fields(body);
        hello.take(2 + 32);
        let mut reversed = random;
        reversed.reverse();
        assert_eq!(hello.vector(1), reversed);
        assert_eq!(
            hello.vector(2),
            [0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2f]
        );
        assert_eq!(hello.vector(1), [0]);
        let found = extensions(hello.vector(2));
        assert!(hello.done());
        let kinds: Vec<usize> = found.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(kinds, [0, 10, 13, 16, 43]);
        // server_name: a list of one entry, host_name (0) and the name.
        let mut names = fields(found[0].1);
        let mut entry = fields(names.vector(2));
        assert!(names.done());
        assert_eq!(entry.number(1), 0);
        assert_eq!(entry.vector(2), b"www.example.test");
        assert!(entry.done());
        assert_eq!(found[1].1, [0, 2, 0x00, 0x1d]);
        assert_eq!(found[2].1, [0, 4, 0x08, 0x07, 0x04, 0x03]);
        let mut protocols = fields(found[3].1);
        let mut list = fields(protocols.vector(2));
        assert!(protocols.done());
        assert_eq!(list.vector(1), b"h2");
        assert_eq!(list.vector(1), b"http/1.1");
        assert!(list.done());
        assert_eq!(found[4].1, [4, 0x03, 0x04, 0x03, 0x03]);
    }

    /// Verifies: REQ-IDS-35. Technique: partition. Oracle: specification
    /// (RFC 6066 section 3, RFC 7301 section 3.1 and RFC 8446 section
    /// 4.2.1: each extension sent only where it says something; RFC 5246
    /// section 7.4.1.2: a hello of TLS 1.2 without `supported_versions`).
    #[test]
    fn a_client_hello_leaves_out_the_extensions_it_has_nothing_for() {
        let hello = ClientHello {
            protocols: Vec::new(),
            versions: Vec::new(),
            session: Vec::new(),
            ..ClientHello::new([7; 32], None)
        };
        let bytes = hello.handshake();
        let (_, body) = handshake(&bytes);
        let mut hello = fields(body);
        hello.take(2 + 32);
        assert_eq!(hello.vector(1).len(), 0);
        assert_eq!(hello.vector(2).len(), 8);
        assert_eq!(hello.vector(1), [0]);
        let kinds: Vec<usize> = extensions(hello.vector(2))
            .iter()
            .map(|(kind, _)| *kind)
            .collect();
        assert_eq!(kinds, [10, 13]);
        assert!(hello.done());
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 5246 section 7.4.1.3's `ServerHello`, section 7.4.2's
    /// Certificate -- a list of three bytes' length, each certificate after
    /// three bytes of its own -- and section 7.4.5's `ServerHelloDone`).
    #[test]
    fn a_server_s_hello_certificates_and_done_are_laid_out_as_tls_1_2_says() {
        let hello = ServerHello {
            random: [9; 32],
            cipher: 0xc02f,
            session: vec![1, 2, 3],
        };
        let bytes = hello.handshake();
        let (kind, body) = handshake(&bytes);
        assert_eq!(kind, 2);
        let mut read = fields(body);
        assert_eq!(read.number(2), 0x0303);
        assert_eq!(read.take(32), [9; 32]);
        assert_eq!(read.vector(1), [1, 2, 3]);
        assert_eq!(read.number(2), 0xc02f);
        assert_eq!(read.number(1), 0);
        assert!(read.done(), "no extensions");

        let chain = vec![vec![0x30, 0x01, 0xaa], vec![0x30; 300]];
        let bytes = certificates(&chain);
        let (kind, body) = handshake(&bytes);
        assert_eq!(kind, 11);
        let mut read = fields(body);
        let mut list = fields(read.vector(3));
        assert!(read.done());
        assert_eq!(list.vector(3), chain[0]);
        assert_eq!(list.vector(3), chain[1]);
        assert!(list.done());
        assert_eq!(certificates(&[]), [11, 0, 0, 3, 0, 0, 0]);

        assert_eq!(server_hello_done(), [14, 0, 0, 0]);
    }

    /// Each record's type, version and fragment, every byte read.
    fn split(bytes: &[u8]) -> Vec<(usize, usize, &[u8])> {
        let mut read = fields(bytes);
        let mut found = Vec::new();
        while !read.done() {
            let kind = read.number(1);
            let version = read.number(2);
            found.push((kind, version, read.vector(2)));
        }
        found
    }

    /// Every record's fragment, in order, joined.
    fn joined(records: &[(usize, usize, &[u8])]) -> Vec<u8> {
        records
            .iter()
            .flat_map(|(_, _, fragment)| fragment.iter().copied())
            .collect()
    }

    /// Verifies: REQ-IDS-35. Technique: boundary. Oracle: specification
    /// (RFC 5246 section 6.2.1: a record's type, version and two bytes of
    /// length before its fragment, a fragment of at most 2^14 bytes; RFC
    /// 8446 section 5.1: no empty handshake fragment).
    #[test]
    fn records_are_cut_as_asked_and_never_longer_than_two_to_the_fourteen() {
        let bytes: Vec<u8> = (0..10).collect();
        let written = records(HANDSHAKE, TLS_1_0, &bytes, &[3, 0, 2]);
        let read = split(&written);
        let lengths: Vec<usize> = read.iter().map(|(_, _, fragment)| fragment.len()).collect();
        assert_eq!(lengths, [3, 2, 5]);
        assert!(
            read.iter()
                .all(|(kind, version, _)| (*kind, *version) == (22, 0x0301))
        );
        assert_eq!(joined(&read), bytes);

        let long = vec![0x5a; (1 << 14) + 1];
        let written = records(23, TLS_1_2, &long, &[]);
        let read = split(&written);
        let lengths: Vec<usize> = read.iter().map(|(_, _, fragment)| fragment.len()).collect();
        assert_eq!(lengths, [1 << 14, 1]);
        assert_eq!(read[0].1, 0x0303);

        assert_eq!(records(HANDSHAKE, TLS_1_3, &[], &[]).len(), 0);
        assert_eq!(
            records(HANDSHAKE, TLS_1_3, &[1], &[5, 5]),
            [22, 3, 4, 0, 1, 1]
        );
    }

    /// Verifies: REQ-IDS-35. Technique: example. Oracle: specification
    /// (RFC 5280 section 4.1.2.6's subject's common name and section
    /// 4.2.1.6's `dNSName` entries, section 4.1.2.5's validity; RFC 8032 section
    /// 5.1.6: an Ed25519 signature is the same for the same key and
    /// message).
    #[test]
    fn a_certificate_from_a_seed_names_its_server_and_is_the_same_each_time() {
        let names = ["example.test", "www.example.test"];
        let der = certificate("example.test", &names, [3; 32]).expect("made");
        let read = Certificate::read_der(&der).expect("a certificate");
        assert_eq!(read.subject_common_name().as_deref(), Some("example.test"));
        assert_eq!(read.dns_names(), names);
        assert_eq!(read.not_before().expect("a time"), i64::from(EPOCH));
        assert_eq!(
            read.not_after().expect("a time"),
            i64::from(EPOCH) + 365 * 86_400
        );
        assert!(read.signed_itself().expect("checked"));
        assert_eq!(read.serial().expect("a serial"), [1]);
        assert_eq!(
            certificate("example.test", &names, [3; 32]).expect("made"),
            der
        );
        assert_ne!(
            certificate("example.test", &names, [4; 32]).expect("made"),
            der
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-IDS-35. Technique: property. Oracle:
        /// specification (RFC 5246 section 6.2.1: records of any bytes cut
        /// anywhere carry the bytes in order, each fragment of 1 to 2^14
        /// bytes after its header).
        #[test]
        fn any_bytes_cut_anywhere_are_carried_whole_in_records(
            bytes in proptest::collection::vec(any::<u8>(), 0..40_000),
            sizes in proptest::collection::vec(0_usize..20_000, 0..6),
        ) {
            let written = records(HANDSHAKE, TLS_1_2, &bytes, &sizes);
            let read = split(&written);
            prop_assert_eq!(joined(&read), bytes);
            prop_assert!(read
                .iter()
                .all(|(kind, version, fragment)| *kind == 22
                    && *version == 0x0303
                    && (1..=16_384).contains(&fragment.len())));
            prop_assert!(read.len() <= sizes.len().max(1) + 3);
        }
    }
}
