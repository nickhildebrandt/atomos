// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The encryption dictionary (ISO 32000-2 section 7.6.2, Tables 20, 21, 25
//! and 27; ISO/TS 32003), read into what the handlers need: every entry a
//! document controls checked before it is believed, every value it may
//! leave out given its default.

use atomos_cryptography::pdf::{Method, Revision};

use crate::error::SecurityHandler;
use crate::object::keys::{
    CF, CFM, EFF, ENCRYPT_METADATA, FILTER, IDENTITY, LENGTH, O, OE, P, PERMS, R, RECIPIENTS,
    STM_F, STR_F, SUB_FILTER, U, UE, V,
};
use crate::object::{Dictionary, Name, Object, String};

/// A crypt filter, as a document names one (section 7.6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptFilter {
    /// `/Identity`, or a filter whose method is `/None`: the data is
    /// plain.
    Identity,
    /// A filter of this method.
    Method(Method),
    /// A name the dictionary does not define, or a method the
    /// specification does not: the data cannot be decrypted.
    Unknown,
}

/// The security handler a dictionary names, with the standard handler's
/// revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handler {
    /// `/Standard`, of this revision.
    Standard(Revision),
    /// A public-key handler: `/Adobe.PubSec`, or the `adbe.pkcs7.s3`,
    /// `s4` and `s5` sub-filters.
    PublicKey,
}

/// Why a dictionary names nothing atomos reads: the handler it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unsupported {
    /// The handler, as the error that refuses the document names it.
    pub handler: SecurityHandler,
}

/// An encryption dictionary, read. Its `Debug` shows the handler, the
/// key's length, the permissions and the crypt filters, never the
/// entries a key is derived from.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionDictionary {
    /// The handler.
    pub handler: Handler,
    /// The file key's length in bytes: 5 to 16 for RC4 and AES-128, 32 for
    /// AES-256.
    pub key_length: usize,
    /// `/O`.
    pub owner: Vec<u8>,
    /// `/U`.
    pub user: Vec<u8>,
    /// `/OE`.
    pub owner_key: Vec<u8>,
    /// `/UE`.
    pub user_key: Vec<u8>,
    /// `/P`, as a 32-bit integer: a document may write it as a number of
    /// 32 bits read without its sign.
    pub permissions: i32,
    /// `/Perms`.
    pub permissions_sealed: Vec<u8>,
    /// `/EncryptMetadata`, true where it is left out.
    pub encrypt_metadata: bool,
    /// Strings' filter (`/StrF`).
    pub strings: CryptFilter,
    /// Streams' filter (`/StmF`).
    pub streams: CryptFilter,
    /// Embedded files' filter (`/EFF`, else the streams').
    pub embedded_files: CryptFilter,
    /// The crypt filters `/CF` defines, by name.
    pub filters: Vec<(Vec<u8>, CryptFilter)>,
    /// A public-key handler's recipients' envelopes (`/Recipients`, of the
    /// dictionary or of the streams' crypt filter), in order.
    pub recipients: Vec<Vec<u8>>,
}

impl std::fmt::Debug for EncryptionDictionary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncryptionDictionary")
            .field("handler", &self.handler)
            .field("key_length", &self.key_length)
            .field("permissions", &self.permissions)
            .field("strings", &self.strings)
            .field("streams", &self.streams)
            .field("embedded_files", &self.embedded_files)
            .finish_non_exhaustive()
    }
}

/// The most crypt filters a dictionary defines that are read: no document
/// needs more than one for each of strings, streams and embedded files.
const MOST_FILTERS: usize = 16;

/// The most recipients a dictionary may name: a document is shared with
/// a few people, each a recipient of a small envelope.
const MOST_RECIPIENTS: usize = 32;

/// The longest envelope of one recipient: a key wrapped for one person,
/// their certificate's issuer and serial number, and the 24 bytes it
/// seals. A dictionary that names more, or longer ones, is refused, so
/// that its copies stay within a fixed small amount (REQ-PDF-5).
const MOST_RECIPIENT_BYTES: usize = 8192;

/// The longest name of a crypt filter that is read: PDF's own limit on a
/// name (ISO 32000-2 Annex C).
const MOST_NAME_BYTES: usize = 127;

/// The bytes of `/O` and `/U` that any revision reads (revisions 5 to 7:
/// 32 of hash, 8 of validation salt, 8 of key salt).
const ENTRY: usize = 48;

/// The bytes of `/OE` and `/UE`.
const KEY_ENTRY: usize = 32;

/// The bytes of `/Perms`.
const PERMISSIONS_ENTRY: usize = 16;

impl EncryptionDictionary {
    /// `dictionary` read as an encryption dictionary.
    ///
    /// # Errors
    ///
    /// [`Unsupported`] for a handler other than the standard and the
    /// public-key ones, a `/V` or `/R` of none of their versions or of
    /// none that go together, a key length outside the version's, a crypt
    /// filter of strings, streams or embedded files that is undefined or
    /// another revision's, and a public-key handler's recipients past
    /// their bounds.
    pub fn read(dictionary: &Dictionary<'_>) -> Result<Self, Unsupported> {
        let filter = dictionary.get::<Name<'_>>(FILTER);
        let sub_filter = dictionary.get::<Name<'_>>(SUB_FILTER);
        let public_key = matches!(filter.as_deref(), Some(b"Adobe.PubSec"))
            || matches!(
                sub_filter.as_deref(),
                Some(b"adbe.pkcs7.s3" | b"adbe.pkcs7.s4" | b"adbe.pkcs7.s5")
            );
        let standard = filter.as_deref() == Some(b"Standard");
        let refused = |handler| Unsupported { handler };
        let handler_kind = if standard {
            SecurityHandler::Standard
        } else if public_key {
            SecurityHandler::PublicKey
        } else {
            return Err(refused(SecurityHandler::Other));
        };
        let version = dictionary.get::<i64>(V).unwrap_or(0);
        let handler = if standard {
            let revision = dictionary
                .get::<i64>(R)
                .and_then(Revision::of)
                .ok_or(refused(handler_kind))?;
            Handler::Standard(revision)
        } else {
            Handler::PublicKey
        };
        let encrypt_metadata = dictionary.get::<bool>(ENCRYPT_METADATA).unwrap_or(true);
        let filters = crypt_filters(dictionary);
        let (strings, streams, embedded_files, key_length) = match version {
            1 | 2 => {
                let bits = if version == 1 {
                    40
                } else {
                    dictionary.get::<i64>(LENGTH).unwrap_or(40)
                };
                let rc4 = CryptFilter::Method(Method::Rc4);
                (
                    rc4,
                    rc4,
                    rc4,
                    rc4_length(bits).ok_or(refused(handler_kind))?,
                )
            }
            4..=6 => {
                let named = |key: &[u8]| {
                    dictionary
                        .get::<Name<'_>>(key)
                        .map_or(CryptFilter::Identity, |name| chosen(&filters, &name))
                };
                let strings = named(STR_F);
                let streams = named(STM_F);
                let embedded_files = if dictionary.contains_key(EFF) {
                    named(EFF)
                } else {
                    streams
                };
                let key_length = if version == 4 {
                    rc4_length(dictionary.get::<i64>(LENGTH).unwrap_or(128))
                        .ok_or(refused(handler_kind))?
                } else {
                    atomos_cryptography::pdf::KEY
                };
                (strings, streams, embedded_files, key_length)
            }
            _ => return Err(refused(handler_kind)),
        };
        if !together(handler, version, [strings, streams, embedded_files]) {
            return Err(refused(handler_kind));
        }
        let key_length = match handler {
            Handler::Standard(revision) if revision.is_aes_256() => atomos_cryptography::pdf::KEY,
            Handler::Standard(Revision::R2) => 5,
            _ => key_length,
        };
        let recipients = if public_key {
            recipients(dictionary, filters_dictionary(dictionary).as_ref(), STM_F)
                .ok_or(refused(handler_kind))?
        } else {
            Vec::new()
        };
        Ok(Self {
            handler,
            key_length,
            owner: bytes(dictionary, O, ENTRY),
            user: bytes(dictionary, U, ENTRY),
            owner_key: bytes(dictionary, OE, KEY_ENTRY),
            user_key: bytes(dictionary, UE, KEY_ENTRY),
            permissions: permissions(dictionary),
            permissions_sealed: bytes(dictionary, PERMS, PERMISSIONS_ENTRY),
            encrypt_metadata,
            strings,
            streams,
            embedded_files,
            filters,
            recipients,
        })
    }
}

/// Whether `handler`, `version` and the crypt filters `used` go together:
/// AES-256's versions with AES-256's revisions alone, and each filter with
/// the key its version derives (Tables 20 and 21); an undefined filter
/// with none.
fn together(handler: Handler, version: i64, used: [CryptFilter; 3]) -> bool {
    let aes_256 = version >= 5;
    if let Handler::Standard(revision) = handler
        && revision.is_aes_256() != aes_256
    {
        return false;
    }
    used.into_iter().all(|filter| match filter {
        CryptFilter::Identity => true,
        CryptFilter::Method(Method::AesV3 | Method::AesV4) => aes_256,
        CryptFilter::Method(Method::Rc4 | Method::AesV2) => !aes_256,
        CryptFilter::Unknown => false,
    })
}

/// A key length of `bits` in bytes, where it is RC4's and AES-128's: a
/// multiple of 8 from 40 to 128. Some writers give it in bytes (5 to 16):
/// read so.
fn rc4_length(bits: i64) -> Option<usize> {
    let bytes = if (5..=16).contains(&bits) {
        bits
    } else if (40..=128).contains(&bits) && bits % 8 == 0 {
        bits / 8
    } else {
        return None;
    };
    usize::try_from(bytes).ok()
}

/// A string entry's first `most` bytes, all a revision reads of it; empty
/// where there is none.
fn bytes(dictionary: &Dictionary<'_>, key: &[u8], most: usize) -> Vec<u8> {
    dictionary.get::<String<'_>>(key).map_or_default(|string| {
        let bytes = string.as_bytes();
        bytes.get(..most).unwrap_or(bytes).to_vec()
    })
}

/// `/P` as 32 bits: a negative integer as it is, a positive one of 32 bits
/// taken without its sign (some writers write -4 as 4294967292).
fn permissions(dictionary: &Dictionary<'_>) -> i32 {
    let value = dictionary.get::<i64>(P).unwrap_or(0);
    i32::try_from(value)
        .or_else(|_| u32::try_from(value).map(|bits| i32::from_ne_bytes(bits.to_ne_bytes())))
        .unwrap_or(0)
}

/// `/CF`, where it is a dictionary.
fn filters_dictionary<'a>(dictionary: &Dictionary<'a>) -> Option<Dictionary<'a>> {
    dictionary.get::<Dictionary<'_>>(CF)
}

/// The crypt filters `/CF` defines: each name and its method.
fn crypt_filters(dictionary: &Dictionary<'_>) -> Vec<(Vec<u8>, CryptFilter)> {
    let Some(filters) = filters_dictionary(dictionary) else {
        return Vec::new();
    };
    filters
        .keys()
        .filter(|name| name.len() <= MOST_NAME_BYTES)
        .take(MOST_FILTERS)
        .map(|name| {
            let method = filters
                .get::<Dictionary<'_>>(&*name)
                .and_then(|filter| filter.get::<Name<'_>>(CFM))
                .map_or(CryptFilter::Identity, |method| match &*method {
                    b"None" => CryptFilter::Identity,
                    b"V2" => CryptFilter::Method(Method::Rc4),
                    b"AESV2" => CryptFilter::Method(Method::AesV2),
                    b"AESV3" => CryptFilter::Method(Method::AesV3),
                    b"AESV4" => CryptFilter::Method(Method::AesV4),
                    _ => CryptFilter::Unknown,
                });
            (name.to_vec(), method)
        })
        .collect()
}

/// The filter `name` names: `/Identity`, or one of `/CF`.
fn chosen(filters: &[(Vec<u8>, CryptFilter)], name: &[u8]) -> CryptFilter {
    if name == IDENTITY {
        return CryptFilter::Identity;
    }
    filters
        .iter()
        .find(|(known, _)| known.as_slice() == name)
        .map_or(CryptFilter::Unknown, |(_, filter)| *filter)
}

/// A public-key handler's recipients: the dictionary's `/Recipients`
/// (sub-filters s3 and s4), else those of the crypt filter `/StmF` names
/// (s5); a string or an array of strings. None where they are more than
/// [`MOST_RECIPIENTS`] or one is longer than [`MOST_RECIPIENT_BYTES`].
fn recipients(
    dictionary: &Dictionary<'_>,
    filters: Option<&Dictionary<'_>>,
    default: &[u8],
) -> Option<Vec<Vec<u8>>> {
    let own = listed(dictionary.get::<Object<'_>>(RECIPIENTS))?;
    if !own.is_empty() {
        return Some(own);
    }
    let Some(name) = dictionary.get::<Name<'_>>(default) else {
        return Some(Vec::new());
    };
    let named = filters.and_then(|filters| filters.get::<Dictionary<'_>>(&*name));
    listed(named.and_then(|filter| filter.get::<Object<'_>>(RECIPIENTS)))
}

/// A string, or the strings of an array, each copied; none where they
/// are past their bounds.
fn listed(object: Option<Object<'_>>) -> Option<Vec<Vec<u8>>> {
    let strings: Vec<String<'_>> = match object {
        Some(Object::String(string)) => vec![string],
        Some(Object::Array(array)) => array
            .iter::<String<'_>>()
            .take(MOST_RECIPIENTS + 1)
            .collect(),
        _ => Vec::new(),
    };
    if strings.len() > MOST_RECIPIENTS {
        return None;
    }
    strings
        .iter()
        .map(|string| {
            let bytes = string.as_bytes();
            (bytes.len() <= MOST_RECIPIENT_BYTES).then(|| bytes.to_vec())
        })
        .collect()
}
