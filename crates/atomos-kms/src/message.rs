// SPDX-License-Identifier: Apache-2.0

//! KMS v2's messages, as `staging/src/k8s.io/kms/apis/v2/api.proto` of
//! Kubernetes v1.37.4 defines them (proto3, package `v2`; the file pinned
//! by its SHA-256 in `tests/fixtures/kms-proto/SHA256SUMS`):
//!
//! ```text
//! service KeyManagementService {
//!     rpc Status(StatusRequest) returns (StatusResponse) {}
//!     rpc Decrypt(DecryptRequest) returns (DecryptResponse) {}
//!     rpc Encrypt(EncryptRequest) returns (EncryptResponse) {}
//! }
//! StatusRequest   {}
//! StatusResponse  { string version = 1; string healthz = 2; string key_id = 3; }
//! DecryptRequest  { bytes ciphertext = 1; string uid = 2; string key_id = 3;
//!                   map<string, bytes> annotations = 4; }
//! DecryptResponse { bytes plaintext = 1; }
//! EncryptRequest  { bytes plaintext = 1; string uid = 2; }
//! EncryptResponse { bytes ciphertext = 1; string key_id = 2;
//!                   map<string, bytes> annotations = 3; }
//! ```
//!
//! The requests are read and the responses written, as the plugin's side
//! takes and gives them. Read as proto3 reads: a field missing is its
//! default, a field given twice is its last, a map's key given twice its
//! last value, and a field the schema does not know is read past; a
//! string's bytes are UTF-8. One reading is stricter than Google's runtimes:
//! a field the schema knows, on the wire as another type than the schema
//! gives it, is refused, where they keep it as a field they do not know --
//! no API server writes one, and a request that holds one is no request of
//! the schema. A request is read only within [`REQUEST_LONGEST`] bytes.
//! atomos writes no annotations, so a response has none; a request's are
//! read, for the plugin to refuse.

use std::collections::BTreeMap;

use atomos_protobuf::{Field, Fields};
use atomos_secret::{Buffer, Bytes};

/// The service's full name: the proto's package and its service.
pub const SERVICE: &str = "v2.KeyManagementService";

/// The version a `Status` answers, which the API server requires: `v2`
/// (`KMSAPIVersionv2`, kmsv2/envelope.go).
pub const VERSION: &str = "v2";

/// The `healthz` of a plugin that serves: `ok`, the one the API server
/// counts as healthy.
pub const HEALTHY: &str = "ok";

/// The length of a data encryption key's seed, which an API server asks to
/// be sealed: 32 bytes (`DEK seed` since `KMSv2KDF`).
pub const SEED: usize = 32;

/// The longest key ID an API server takes (`KeyIDMaxSize`, 1 KiB).
pub const KEY_ID_LONGEST: usize = 1024;

/// The longest sealed seed an API server takes
/// (`encryptedDEKSourceMaxSize`, 1 KiB).
pub const CIPHERTEXT_LONGEST: usize = 1024;

/// The most bytes of annotations, keys and values together, an API server
/// takes (`annotationsMaxSize`, 32 KiB).
pub const ANNOTATIONS_LARGEST: usize = 32 * 1024;

/// The longest request the plugin reads: room for the largest request an
/// API server sends -- a `DecryptRequest` of a sealed seed and a key ID of
/// 1 KiB each and 32 KiB of annotations, with a UID and every field's key
/// and length -- and less than gRPC's own 4 MiB default.
pub const REQUEST_LONGEST: usize = 64 * 1024;

// The largest request an API server sends fits: the bounds of what it
// sends, and 1 KiB for a UID and every field's key and length.
const _: () =
    assert!(CIPHERTEXT_LONGEST + KEY_ID_LONGEST + ANNOTATIONS_LARGEST + 1024 <= REQUEST_LONGEST);

/// One of the service's three methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `Status`: the version, the health and the key ID sealed under now.
    Status,
    /// `Decrypt`: a sealed seed opened.
    Decrypt,
    /// `Encrypt`: a seed sealed.
    Encrypt,
}

impl Method {
    /// The three, in the proto's order.
    pub const ALL: [Self; 3] = [Self::Status, Self::Decrypt, Self::Encrypt];

    /// The method's word in the service.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Status => "Status",
            Self::Decrypt => "Decrypt",
            Self::Encrypt => "Encrypt",
        }
    }

    /// The path gRPC calls it by: `/v2.KeyManagementService/<name>`.
    #[must_use]
    pub fn path(self) -> String {
        format!("/{SERVICE}/{}", self.word())
    }

    /// The method `path` calls, if it is one of the three.
    #[must_use]
    pub fn of_path(path: &str) -> Option<Self> {
        let name = path
            .strip_prefix('/')?
            .strip_prefix(SERVICE)?
            .strip_prefix('/')?;
        Self::ALL.into_iter().find(|method| method.word() == name)
    }
}

/// Why bytes are no request the plugin reads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// The request is longer than [`REQUEST_LONGEST`].
    #[error(
        "the request is {length} bytes, longer than the {REQUEST_LONGEST} bytes a KMS plugin's \
         request takes"
    )]
    Long {
        /// Its length.
        length: usize,
    },
    /// The bytes are no protocol buffer of the request's message.
    #[error(transparent)]
    Wire(#[from] atomos_protobuf::Error),
}

/// The fields of `bytes` as the message `within` names, once its length is
/// held to [`REQUEST_LONGEST`].
fn request<'a>(bytes: &'a [u8], within: &'static str) -> Result<Fields<'a>, Unreadable> {
    if bytes.len() > REQUEST_LONGEST {
        return Err(Unreadable::Long {
            length: bytes.len(),
        });
    }
    Ok(Fields::of(bytes, within))
}

/// A `StatusRequest`, which has no field: every field it carries is one
/// the schema does not know, read past.
///
/// # Errors
///
/// [`Unreadable`] where the bytes are longer than [`REQUEST_LONGEST`] or no
/// protocol buffer.
pub fn read_status_request(bytes: &[u8]) -> Result<(), Unreadable> {
    let mut fields = request(bytes, "the status request")?;
    while fields.next_field()?.is_some() {}
    Ok(())
}

/// What a `Status` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    /// `healthz`, 2: [`HEALTHY`], or why the plugin does not serve.
    pub healthz: String,
    /// `key_id`, 3: the key ID new seeds are sealed under.
    pub key_id: String,
}

impl StatusResponse {
    /// The response's bytes, `version` (1) [`VERSION`].
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            atomos_protobuf::delimited_len(1, VERSION.len())
                + atomos_protobuf::delimited_len(2, self.healthz.len())
                + atomos_protobuf::delimited_len(3, self.key_id.len()),
        );
        atomos_protobuf::put_delimited(&mut out, 1, VERSION.as_bytes());
        atomos_protobuf::put_delimited(&mut out, 2, self.healthz.as_bytes());
        atomos_protobuf::put_delimited(&mut out, 3, self.key_id.as_bytes());
        out
    }
}

/// An `EncryptRequest`: a seed to seal.
#[derive(Debug)]
pub struct EncryptRequest {
    /// `plaintext`, 1: the seed, held as a secret from the moment it is
    /// read.
    pub plaintext: Bytes,
    /// `uid`, 2: the request's ID, as the API server logs it.
    pub uid: String,
}

impl EncryptRequest {
    /// The bytes as an `EncryptRequest`.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where the bytes are longer than [`REQUEST_LONGEST`]
    /// or no protocol buffer of the message.
    pub fn read(bytes: &[u8]) -> Result<Self, Unreadable> {
        let mut fields = request(bytes, "the encrypt request")?;
        let mut read = Self {
            plaintext: atomos_secret::bytes(&[]),
            uid: String::new(),
        };
        while let Some(field) = fields.next_field()? {
            match field.number() {
                1 => read.plaintext = atomos_secret::bytes(field.borrowed()?),
                2 => read.uid = field.text("the encrypt request's uid")?,
                _ => {}
            }
        }
        Ok(read)
    }
}

/// What an `Encrypt` answers: the sealed seed and the key ID it was sealed
/// under, and no annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptResponse {
    /// `ciphertext`, 1: the sealed seed.
    pub ciphertext: Vec<u8>,
    /// `key_id`, 2: the key ID it was sealed under.
    pub key_id: String,
}

impl EncryptResponse {
    /// The response's bytes.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            atomos_protobuf::delimited_len(1, self.ciphertext.len())
                + atomos_protobuf::delimited_len(2, self.key_id.len()),
        );
        atomos_protobuf::put_delimited(&mut out, 1, &self.ciphertext);
        atomos_protobuf::put_delimited(&mut out, 2, self.key_id.as_bytes());
        out
    }
}

/// A `DecryptRequest`: a sealed seed to open, with what the API server
/// kept beside it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecryptRequest {
    /// `ciphertext`, 1: the sealed seed.
    pub ciphertext: Vec<u8>,
    /// `uid`, 2: the request's ID, as the API server logs it.
    pub uid: String,
    /// `key_id`, 3: the key ID the seed was sealed under, as `Encrypt`
    /// answered it.
    pub key_id: String,
    /// `annotations`, 4: what `Encrypt` answered beside it, by key.
    pub annotations: BTreeMap<String, Vec<u8>>,
}

impl DecryptRequest {
    /// The bytes as a `DecryptRequest`.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] where the bytes are longer than [`REQUEST_LONGEST`]
    /// or no protocol buffer of the message.
    pub fn read(bytes: &[u8]) -> Result<Self, Unreadable> {
        let mut fields = request(bytes, "the decrypt request")?;
        let mut read = Self::default();
        while let Some(field) = fields.next_field()? {
            match field.number() {
                1 => read.ciphertext = field.bytes()?,
                2 => read.uid = field.text("the decrypt request's uid")?,
                3 => read.key_id = field.text("the decrypt request's key ID")?,
                4 => {
                    let (key, value) = annotation(&field)?;
                    read.annotations.insert(key, value);
                }
                _ => {}
            }
        }
        Ok(read)
    }
}

/// One entry of a `map<string, bytes>`: a message of its `key` (1) and its
/// `value` (2), either missing its default.
fn annotation(field: &Field<'_>) -> Result<(String, Vec<u8>), atomos_protobuf::Error> {
    let mut entry = field.message("an annotation")?;
    let (mut key, mut value) = (String::new(), Vec::new());
    while let Some(field) = entry.next_field()? {
        match field.number() {
            1 => key = field.text("an annotation's key")?,
            2 => value = field.bytes()?,
            _ => {}
        }
    }
    Ok((key, value))
}

/// What a `Decrypt` answers: the seed opened.
#[derive(Debug)]
pub struct DecryptResponse {
    /// `plaintext`, 1: the seed.
    pub plaintext: Buffer,
}

impl DecryptResponse {
    /// The response's bytes, in secret memory of their own: they hold the
    /// seed.
    #[must_use]
    pub fn written(&self) -> Buffer {
        let plaintext = self.plaintext.expose_secret();
        // The field's head, which holds no secret, written apart; the room
        // made at the response's length first, so that it is never copied.
        let mut head = Vec::new();
        atomos_protobuf::put_delimited_head(&mut head, 1, plaintext.len());
        let mut out = Buffer::with_capacity(atomos_protobuf::delimited_len(1, plaintext.len()));
        out.extend_from_slice(&head);
        out.extend_from_slice(plaintext);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ANNOTATIONS_LARGEST, CIPHERTEXT_LONGEST, DecryptRequest, EncryptRequest, EncryptResponse,
        KEY_ID_LONGEST, Method, REQUEST_LONGEST, StatusResponse, Unreadable, read_status_request,
    };

    /// Verifies: REQ-KMS-6. Technique: partition. Oracle: specification.
    /// gRPC's path, `/<package>.<service>/<method>`, PROTOCOL-HTTP2.md.
    #[test]
    fn a_method_is_called_by_its_service_s_path() {
        let paths: Vec<String> = Method::ALL.iter().map(|method| method.path()).collect();
        assert_eq!(
            paths,
            [
                "/v2.KeyManagementService/Status",
                "/v2.KeyManagementService/Decrypt",
                "/v2.KeyManagementService/Encrypt",
            ]
        );
        for method in Method::ALL {
            assert_eq!(Method::of_path(&method.path()), Some(method));
        }
        for path in [
            "",
            "/",
            "/v2.KeyManagementService",
            "/v2.KeyManagementService/",
            "/v2.KeyManagementService/status",
            "v2.KeyManagementService/Status",
            "/v1beta1.KeyManagementService/Encrypt",
            "/v2.KeyManagementService/Encrypt/",
        ] {
            assert_eq!(Method::of_path(path), None, "{path:?}");
        }
    }

    /// Verifies: REQ-KMS-6. Technique: boundary. Oracle: specification.
    /// The plugin's bound on a request.
    #[test]
    fn a_request_is_read_within_its_bound() {
        // Field 1 as varints of 8 throughout: a message that only reads.
        let mut bytes = Vec::new();
        while bytes.len() + 2 <= REQUEST_LONGEST {
            bytes.extend_from_slice(&[0x08, 0x08]);
        }
        assert_eq!(read_status_request(&bytes), Ok(()));
        let longer = vec![0x08; REQUEST_LONGEST + 1];
        for read in [
            read_status_request(&longer),
            EncryptRequest::read(&longer).map(|_| ()),
            DecryptRequest::read(&longer).map(|_| ()),
        ] {
            assert_eq!(
                read,
                Err(Unreadable::Long {
                    length: REQUEST_LONGEST + 1
                })
            );
        }
        assert_eq!(
            Unreadable::Long { length: 65_537 }.to_string(),
            "the request is 65537 bytes, longer than the 65536 bytes a KMS plugin's request takes"
        );
    }

    /// Verifies: REQ-KMS-6. Technique: boundary. Oracle: specification.
    /// The largest `DecryptRequest` an API server sends -- a sealed seed and
    /// a key ID of 1 KiB each, 32 KiB of annotations and a UID -- is read
    /// whole.
    #[test]
    fn the_largest_request_an_api_server_sends_is_read() {
        let field = |number: u8, bytes: &[u8]| {
            let mut out = vec![number << 3 | 2];
            let mut length = bytes.len();
            while length >= 0x80 {
                out.push(u8::try_from(length & 0x7f).expect("seven bits") | 0x80);
                length >>= 7;
            }
            out.push(u8::try_from(length).expect("seven bits"));
            out.extend_from_slice(bytes);
            out
        };
        let mut bytes = [
            field(1, &[7; CIPHERTEXT_LONGEST]),
            field(2, b"0b0e6a3c-7f5e-4f5f-8f1a-2b3c4d5e6f70"),
            field(3, &[b'k'; KEY_ID_LONGEST]),
        ]
        .concat();
        // Annotations of 32 KiB, keys and values together: 32 entries of a
        // key of 24 bytes and a value of 1000.
        for entry in 0..32 {
            let key = format!("key-{entry:02}.example.com/abcde");
            assert_eq!(key.len(), 24);
            let entry = [field(1, key.as_bytes()), field(2, &[1; 1000])].concat();
            bytes.extend_from_slice(&field(4, &entry));
        }
        assert!(bytes.len() <= REQUEST_LONGEST, "{}", bytes.len());
        let request = DecryptRequest::read(&bytes).expect("the largest request");
        let annotated: usize = request
            .annotations
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        assert_eq!(annotated, ANNOTATIONS_LARGEST);
        assert_eq!(request.ciphertext.len(), CIPHERTEXT_LONGEST);
        assert_eq!(request.key_id.len(), KEY_ID_LONGEST);
    }

    /// Verifies: REQ-KMS-6. Technique: partition. Oracle: specification.
    /// proto3: a missing field is its default, the last of a field given twice
    /// wins, an unknown field is read past, a map's later key wins.
    #[test]
    fn a_request_is_read_as_proto3_reads_it() {
        let encrypt = EncryptRequest::read(&[]).expect("an empty request");
        assert_eq!(encrypt.plaintext.expose_secret(), b"");
        assert_eq!(encrypt.uid, "");
        let bytes = [
            &[0x0a, 0x01, b'a'][..],   // plaintext "a"
            &[0x12, 0x01, b'u'],       // uid "u"
            &[0x18, 0x05],             // field 3, a varint: unknown
            &[0x0a, 0x02, b'b', b'c'], // plaintext again: "bc" wins
        ]
        .concat();
        let encrypt = EncryptRequest::read(&bytes).expect("a request");
        assert_eq!(encrypt.plaintext.expose_secret(), b"bc");
        assert_eq!(encrypt.uid, "u");
        let bytes = [
            &[0x0a, 0x02, 1, 2][..],                                    // ciphertext
            &[0x12, 0x01, b'u'],                                        // uid
            &[0x1a, 0x03, b'k', b'.', b'1'],                            // key_id "k.1"
            &[0x22, 0x06, 0x0a, 0x01, b'a', 0x12, 0x01, 9],             // annotations a: 9
            &[0x22, 0x03, 0x0a, 0x01, b'b'],                            // b: no value
            &[0x22, 0x06, 0x0a, 0x01, b'a', 0x12, 0x01, 7],             // a again: 7 wins
            &[0x22, 0x00],                                              // an empty entry: "" -> []
            &[0x28, 0x01],                                              // field 5: unknown
            &[0x22, 0x08, 0x0a, 0x01, b'c', 0x18, 0x02, 0x12, 0x01, 3], // c: 3, field 3 unknown
            &[0x22, 0x04, 0x12, 0x01, 5, 0x28],                         // a cut entry
        ]
        .concat();
        let read = DecryptRequest::read(&bytes);
        assert_eq!(
            read.map(|_| ()).map_err(|error| error.to_string()),
            Err("an annotation ends inside a varint begun at byte 53".to_owned())
        );
        let whole = &bytes[..bytes.len() - 6];
        let decrypt = DecryptRequest::read(whole).expect("a request");
        assert_eq!(decrypt.ciphertext, [1, 2]);
        assert_eq!(decrypt.uid, "u");
        assert_eq!(decrypt.key_id, "k.1");
        let annotations: Vec<(&str, &[u8])> = decrypt
            .annotations
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_slice()))
            .collect();
        assert_eq!(
            annotations,
            [
                ("", &[][..]),
                ("a", &[7][..]),
                ("b", &[][..]),
                ("c", &[3][..])
            ]
        );
        assert_eq!(read_status_request(&[0x0a, 0x00, 0x10, 0x01]), Ok(()));
    }

    /// Verifies: REQ-KMS-6. Technique: partition. Oracle: specification.
    /// proto3's string is UTF-8; a field of another wire type than its
    /// schema's is refused.
    #[test]
    fn a_request_s_strings_are_utf_8_and_its_fields_of_their_type() {
        let refusals = [
            (
                EncryptRequest::read(&[0x12, 0x01, 0xff]).map(|_| ()),
                "the encrypt request's uid is not UTF-8 from byte 2",
            ),
            (
                DecryptRequest::read(&[0x1a, 0x01, 0xc3]).map(|_| ()),
                "the decrypt request's key ID is not UTF-8 from byte 2",
            ),
            (
                DecryptRequest::read(&[0x12, 0x01, 0x80]).map(|_| ()),
                "the decrypt request's uid is not UTF-8 from byte 2",
            ),
            (
                DecryptRequest::read(&[0x22, 0x03, 0x0a, 0x01, 0xfe]).map(|_| ()),
                "an annotation's key is not UTF-8 from byte 4",
            ),
            (
                EncryptRequest::read(&[0x08, 0x01]).map(|_| ()),
                "the encrypt request has field 1 at byte 0 as a varint, where its schema has a \
                 length-delimited run",
            ),
            (
                DecryptRequest::read(&[0x0d, 1, 2, 3, 4]).map(|_| ()),
                "the decrypt request has field 1 at byte 0 as four fixed bytes, where its \
                 schema has a length-delimited run",
            ),
            (
                DecryptRequest::read(&[0x22, 0x02, 0x10, 0x01]).map(|_| ()),
                "an annotation has field 2 at byte 2 as a varint, where its schema has a \
                 length-delimited run",
            ),
            (
                read_status_request(&[0x0b]),
                "the status request has a group at byte 0 (wire type 3), which proto3 does not \
                 write",
            ),
        ];
        for (read, said) in refusals {
            assert_eq!(
                read.map_err(|error| error.to_string()),
                Err(said.to_owned())
            );
        }
    }

    /// Verifies: REQ-KMS-7. Technique: partition. Oracle: specification.
    /// Protobuf's encoding of the response's fields, written out by hand.
    #[test]
    fn a_response_is_written_field_by_field() {
        let status = StatusResponse {
            healthz: "ok".to_owned(),
            key_id: "c.1.ab".to_owned(),
        };
        assert_eq!(
            status.written(),
            [
                &[0x0a, 0x02, b'v', b'2'][..],
                &[0x12, 0x02, b'o', b'k'],
                &[0x1a, 0x06, b'c', b'.', b'1', b'.', b'a', b'b'],
            ]
            .concat()
        );
        let encrypt = EncryptResponse {
            ciphertext: vec![1, 2, 3],
            key_id: "k".to_owned(),
        };
        assert_eq!(encrypt.written(), [0x0a, 0x03, 1, 2, 3, 0x12, 0x01, b'k']);
        let decrypt = super::DecryptResponse {
            plaintext: atomos_secret::Buffer::from(&[9; 32][..]),
        };
        let written = decrypt.written();
        assert_eq!(written.expose_secret()[..2], [0x0a, 0x20]);
        assert_eq!(written.expose_secret()[2..], [9; 32]);
        assert_eq!(written.capacity(), 34, "made at its length");
    }
}
