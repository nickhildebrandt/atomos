// SPDX-License-Identifier: Apache-2.0

//! PDF's security handlers' cryptography (ISO 32000-2 section 7.6 and
//! ISO/TS 32003): the one place a PDF's key is derived and its strings and
//! streams are decrypted or encrypted. A standing exception of the policy
//! (EX-10, a format that dictates its ciphers; the owner's grant
//! D-20261223-0640, decision 0254 section 4), bounded to PDF by this
//! module's name: nothing else of atomos reaches these derivations, and
//! every primitive under them is OpenSSL's.
//!
//! What a document fixes, and what is held here:
//!
//! - **Reading** every handler a document may name: the standard security
//!   handler's revisions 2 to 4 (RC4 of 40 to 128 bits and AES-128, the
//!   `AESV2` crypt filter, their keys by MD5 -- Algorithms 1 to 7), revision
//!   5 (Adobe's extension level 3, AES-256 under one SHA-256), revision 6
//!   (AES-256, the `AESV3` crypt filter, Algorithm 2.B's hash of SHA-256,
//!   SHA-384 and SHA-512 rounds, `/Perms` checked -- Algorithms 2.A and 13)
//!   and ISO/TS 32003's revision 7 (AES-256-GCM, the `AESV4` crypt filter,
//!   its keys as revision 6's); and the public-key handlers' file key from
//!   the seed a recipient's envelope holds (section 7.6.5.3; SHA-1 or
//!   SHA-256 over the seed and the recipients).
//! - **Writing** AES-256 alone: revision 6's entries for a new or a kept
//!   file key ([`protect`], Algorithms 8 to 10) and strings and streams
//!   under `AESV3` or `AESV4` ([`encrypt`]). Nothing of an older handler is
//!   ever written (decision 0254 section 6): no function here encrypts
//!   with RC4 or AES-128 or makes an older revision's entries.
//!
//! RC4 comes from OpenSSL's legacy provider, loaded into a library context
//! of its own ([`prepare`]); a confined program loads it before it gives
//! up the paths the provider's module lies under.
//!
//! CBC is malleable and RC4 and AES-CBC authenticate nothing: a reader of
//! an encrypted PDF learns nothing of whether its ciphertext was changed
//! (Muller et al., "Practical Decryption exFiltration", 2019). What follows
//! from that -- content mixed encrypted and plain is said, nothing is
//! fetched or submitted by itself -- is the document reader's.

use atomos_openssl::cipher::Cipher;
use atomos_openssl::cipher_ctx::CipherCtx;
use atomos_openssl::error::ErrorStack;
use atomos_openssl::hash::MessageDigest;
use atomos_openssl::pdf as primitives;
use atomos_secret::{Buffer, SecretBox};

use crate::{policy, random, secret};

/// The 32 bytes a password of revisions 2 to 4 is padded with (Algorithm 2,
/// step a).
pub const PADDING: [u8; 32] = [
    0x28, 0xbf, 0x4e, 0x5e, 0x4e, 0x75, 0x8a, 0x41, 0x64, 0x00, 0x4e, 0x56, 0xff, 0xfa, 0x01, 0x08,
    0x2e, 0x2e, 0x00, 0xb6, 0xd0, 0x68, 0x3e, 0x80, 0x2f, 0x0c, 0xa9, 0xfe, 0x64, 0x53, 0x69, 0x7a,
];

/// The longest password revisions 5 to 7 read, in bytes of its UTF-8
/// (Algorithm 2.A, step a).
pub const PASSWORD_MOST: usize = 127;

/// How long a file key of revisions 5 to 7 is, in bytes: AES-256's.
pub const KEY: usize = 32;

// The binding's AES-256 key is the file key's length.
const _: () = assert!(KEY == primitives::AES_256_KEY);

/// How long a public-key handler's seed is, in bytes (section 7.6.5.3).
pub const SEED: usize = 20;

/// How long a block of AES, and so an IV, is.
const BLOCK: usize = primitives::BLOCK;

/// How long a nonce of `AESV4` is, in bytes (ISO/TS 32003).
const NONCE: usize = 12;

/// How long a tag of `AESV4` is, in bytes (ISO/TS 32003).
const TAG: usize = 16;

/// How long `/O` and `/U` are in revisions 2 to 4, in bytes.
const ENTRY_RC4_ERA: usize = 32;

/// The longest digest of Algorithm 2.B's rounds, SHA-512's, in bytes.
const SHA_MOST: usize = 64;

/// How long `/O` and `/U` are in revisions 5 to 7: a hash and two salts.
const ENTRY: usize = 48;

/// How long a salt of revisions 5 to 7 is.
const SALT: usize = 8;

/// The marker in bytes 9 to 11 of `/Perms` (Algorithm 10, step d).
const PERMISSIONS_MARKER: &[u8; 3] = b"adb";

/// The bits of `/P` a writer chooses (ISO 32000-2 Table 22): 3 to 6, 9,
/// 11 and 12, bit 1 the lowest.
const PERMISSIONS_CHOSEN: u32 = 0x0000_0d3c;

/// The bits of `/P` Table 22 fixes at one: 7, 8 and 10, reserved or
/// deprecated, and 13 to 32 -- bit 13 among them, which ISO/TS 32004
/// section 5 reads as "no MAC required", and atomos writes no MAC. Bits 1
/// and 2 are fixed at zero, in neither mask.
const PERMISSIONS_SET: u32 = 0xffff_f2c0;

/// The revision of the standard security handler (`/R`) a document's
/// encryption dictionary names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Revision {
    /// RC4 with a 40-bit key.
    R2,
    /// RC4 with a key of 40 to 128 bits.
    R3,
    /// RC4 or AES-128 by crypt filters.
    R4,
    /// AES-256 under one SHA-256: Adobe's extension level 3, deprecated by
    /// ISO 32000-2, read alone.
    R5,
    /// AES-256, ISO 32000-2's.
    R6,
    /// AES-256-GCM, ISO/TS 32003's.
    R7,
}

impl Revision {
    /// The revision `/R` names, where it is one of these.
    #[must_use]
    pub fn of(number: i64) -> Option<Self> {
        Some(match number {
            2 => Self::R2,
            3 => Self::R3,
            4 => Self::R4,
            5 => Self::R5,
            6 => Self::R6,
            7 => Self::R7,
            _ => return None,
        })
    }

    /// Whether its file key is AES-256's, derived from a SHA-2 hash
    /// (revisions 5 to 7), rather than MD5's (2 to 4).
    #[must_use]
    pub fn is_aes_256(self) -> bool {
        self >= Self::R5
    }
}

/// The standard security handler's entries of a document's encryption
/// dictionary, each as the file holds it. Its `Debug` shows the revision
/// and the permissions alone.
#[derive(Clone, Copy)]
pub struct Standard<'a> {
    /// `/R`.
    pub revision: Revision,
    /// The file key's length in bytes: `/Length` divided by 8 for
    /// revisions 3 and 4 (5 to 16), 5 for revision 2; for 5 to 7 it is
    /// [`KEY`], whatever is given.
    pub key_length: usize,
    /// `/O`.
    pub owner: &'a [u8],
    /// `/U`.
    pub user: &'a [u8],
    /// `/OE`, revisions 5 to 7.
    pub owner_key: &'a [u8],
    /// `/UE`, revisions 5 to 7.
    pub user_key: &'a [u8],
    /// `/P`, as a 32-bit integer.
    pub permissions: i32,
    /// `/Perms`, revisions 5 to 7.
    pub permissions_sealed: &'a [u8],
    /// `/EncryptMetadata`, true where the dictionary leaves it out.
    pub encrypt_metadata: bool,
    /// The first string of the trailer's `/ID`.
    pub identifier: &'a [u8],
}

impl std::fmt::Debug for Standard<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Standard")
            .field("revision", &self.revision)
            .field("permissions", &self.permissions)
            .finish_non_exhaustive()
    }
}

/// Who a password showed the reader to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// The owner: the document's permissions do not bind the reader.
    Owner,
    /// A user, bound by the permissions.
    User,
}

/// A document's file key, of 5 to 32 bytes: wiped when it goes and never
/// printed.
pub struct FileKey {
    bytes: SecretBox<[u8; KEY]>,
    length: usize,
}

impl std::fmt::Debug for FileKey {
    /// Its length alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "FileKey({} bytes, withheld)", self.length)
    }
}

impl FileKey {
    /// A key of `bytes`, at most [`KEY`] of them.
    fn of(bytes: &[u8]) -> Self {
        let length = bytes.len().min(KEY);
        let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            for (into, from) in key.iter_mut().zip(bytes) {
                *into = *from;
            }
        });
        Self { bytes: key, length }
    }

    /// An AES-256 key written in its box by `open`: one opened from `/UE` or
    /// `/OE`, which never stands outside it.
    fn opened(
        open: impl FnOnce(&mut [u8; KEY]) -> Result<(), ErrorStack>,
    ) -> Result<Self, ErrorStack> {
        let mut bytes = SecretBox::<[u8; KEY]>::default();
        open(bytes.expose_secret_mut())?;
        Ok(Self { bytes, length: KEY })
    }

    /// A fresh random key of AES-256's length, from the generator of
    /// private material: the key a document atomos encrypts is written
    /// under, which [`protect`] draws for each protection it writes.
    ///
    /// # Errors
    ///
    /// [`Error::Unrandom`] where the generator gave nothing.
    pub fn generate() -> Result<Self, Error> {
        let mut key = SecretBox::<[u8; KEY]>::default();
        random::private(key.expose_secret_mut())?;
        Ok(Self {
            bytes: key,
            length: KEY,
        })
    }

    /// How long it is, in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.length
    }

    /// Whether the key is `bytes`, compared in constant time: a key told by
    /// its value, as a reference reader prints it (qpdf's
    /// `--show-encryption-key`).
    #[must_use]
    pub fn equals(&self, bytes: &[u8]) -> bool {
        secret::equal(self.bytes(), bytes)
    }

    /// Whether it is empty: never, a key has 5 bytes at the least.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Its bytes.
    fn bytes(&self) -> &[u8] {
        self.bytes
            .expose_secret()
            .get(..self.length)
            .unwrap_or_default()
    }

    /// Its bytes as AES-256's key, where it is one.
    fn aes_256(&self) -> Option<&[u8; KEY]> {
        (self.length == KEY).then(|| self.bytes.expose_secret())
    }
}

/// What a password showed: the file key and who the reader is, or why it
/// opened nothing.
#[derive(Debug)]
pub enum Authentication {
    /// The password is the owner's or a user's.
    Opened {
        /// Who it showed the reader to be.
        authority: Authority,
        /// The key every string and stream is decrypted with.
        key: FileKey,
    },
    /// The password is neither.
    Refused,
    /// The password derives a key, but `/Perms` does not decrypt under it
    /// to the dictionary's permissions, its `/EncryptMetadata` and the
    /// marker `adb`: the dictionary was changed after it was written
    /// (Algorithm 13), and the key is not handed out.
    PermissionsForged,
}

atomos_error::error! {
    /// Why a derivation or an encryption could not be made.
    #[derive(Debug)]
    pub enum Error {
        /// An entry of the encryption dictionary is shorter than its revision
        /// writes it, or its key length is none the revision allows.
        #[error("the encryption dictionary's {entry} is not as revision {revision:?} writes it")]
        Malformed {
            /// The entry: `/O`, `/U`, `/OE`, `/UE`, `/Perms` or `/Length`.
            entry: &'static str,
            /// The revision.
            revision: Revision,
        },
        /// A public-key handler's `/Length`, in bytes, that its digest cannot
        /// give: under 5, or longer than the digest (ISO 32000-2 section
        /// 7.6.5.3).
        #[error("a public-key handler's key of {0} bytes is none its digest gives")]
        RecipientsLength(usize),
        /// A key of another kind than the one asked for: an older handler's,
        /// for an encryption atomos writes with AES-256 alone.
        #[error("atomos encrypts with AES-256 alone, and this key is a key of {0} bytes")]
        NotAes256(usize),
        /// No salt, IV or key could be made.
        #[error(transparent)]
        Unrandom(#[from] random::Unavailable),
        /// OpenSSL refused.
        #[error("OpenSSL refused PDF's cryptography: {why}")]
        Library {
            /// What OpenSSL said.
            why: crate::Refused,
        },
    }
}

impl From<ErrorStack> for Error {
    fn from(stack: ErrorStack) -> Self {
        Self::Library { why: stack.into() }
    }
}

atomos_error::error! {
    /// Why a string or a stream did not decrypt: deliberately nothing more --
    /// a padding oracle is told nothing but that it failed.
    #[error("the string or stream did not decrypt")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Undecrypted;
}

/// Loads OpenSSL's legacy provider, which RC4 comes from, into this
/// module's library context: what a confined program calls before it gives
/// up the paths the provider's module lies under. Calling it again does
/// nothing.
///
/// # Errors
///
/// [`Error::Library`] where OpenSSL has no legacy provider.
pub fn prepare() -> Result<(), Error> {
    Ok(primitives::prepare()?)
}

/// `password`, truncated or padded to 32 bytes with [`PADDING`]
/// (Algorithm 2, step a), made in a secret's box (decision 0156), wiped
/// when it goes, whichever way the function that holds it returns.
fn padded(password: &[u8]) -> SecretBox<[u8; 32]> {
    SecretBox::init_with_mut(|out: &mut [u8; 32]| {
        let length = password.len().min(32);
        let (head, tail) = out.split_at_mut(length);
        head.copy_from_slice(password.get(..length).unwrap_or_default());
        tail.copy_from_slice(PADDING.get(..32 - length).unwrap_or_default());
    })
}

/// MD5 of the parts, in order, written into `out`, a secret's room.
fn md5(parts: &[&[u8]], out: &mut [u8; 16]) -> Result<(), ErrorStack> {
    primitives::digest(MessageDigest::md5(), parts, out)
}

/// The 50 rounds of MD5 of Algorithm 2, step g, and Algorithm 3, step c
/// (revisions 3 and 4): each over the first `length` bytes of the digest
/// before it, every digest held in a secret's room.
fn fifty_md5(digest: &mut SecretBox<[u8; 16]>, length: usize) -> Result<(), ErrorStack> {
    let mut next = SecretBox::<[u8; 16]>::default();
    for _ in 0..50 {
        let before = digest.expose_secret().get(..length).unwrap_or_default();
        md5(&[before], next.expose_secret_mut())?;
        digest
            .expose_secret_mut()
            .copy_from_slice(next.expose_secret());
    }
    Ok(())
}

/// The entry `entry` of the handler, its first `length` bytes, where it
/// has as many.
fn entry<'a>(
    bytes: &'a [u8],
    length: usize,
    name: &'static str,
    revision: Revision,
) -> Result<&'a [u8], Error> {
    bytes.get(..length).ok_or(Error::Malformed {
        entry: name,
        revision,
    })
}

/// The file key's length of revisions 2 to 4: 5 bytes for revision 2,
/// 5 to 16 for 3 and 4.
fn rc4_era_length(handler: &Standard<'_>) -> Result<usize, Error> {
    match handler.revision {
        Revision::R2 => Ok(5),
        _ if (5..=16).contains(&handler.key_length) => Ok(handler.key_length),
        revision => Err(Error::Malformed {
            entry: "/Length",
            revision,
        }),
    }
}

/// Algorithm 2: the file key of revisions 2 to 4 from the padded password
/// `padded`.
fn rc4_era_file_key(handler: &Standard<'_>, padded: &[u8; 32]) -> Result<FileKey, Error> {
    let length = rc4_era_length(handler)?;
    let owner = entry(handler.owner, ENTRY_RC4_ERA, "/O", handler.revision)?;
    let permissions = handler.permissions.to_le_bytes();
    let metadata: &[u8] = if handler.revision >= Revision::R4 && !handler.encrypt_metadata {
        &[0xff; 4]
    } else {
        &[]
    };
    let mut digest = SecretBox::<[u8; 16]>::default();
    md5(
        &[padded, owner, &permissions, handler.identifier, metadata],
        digest.expose_secret_mut(),
    )?;
    if handler.revision >= Revision::R3 {
        fifty_md5(&mut digest, length)?;
    }
    Ok(FileKey::of(
        digest.expose_secret().get(..length).unwrap_or_default(),
    ))
}

/// RC4 of `data` under `key` with each byte of the key combined by XOR with
/// `round`: the rounds of Algorithms 3, 5 and 7.
/// Its key is held in a secret's box and its output in secret memory made
/// at once with the room OpenSSL asks for, so that it never moves.
fn rc4_round(key: &[u8], round: u8, data: &[u8]) -> Result<Buffer, ErrorStack> {
    let mut keyed = SecretBox::<[u8; primitives::RC4_KEY_MOST]>::default();
    let keyed = keyed
        .expose_secret_mut()
        .get_mut(..key.len())
        .unwrap_or_default();
    for (into, byte) in keyed.iter_mut().zip(key) {
        *into = byte ^ round;
    }
    let mut out = Buffer::with_capacity(data.len() + 2 * BLOCK);
    primitives::decrypt_rc4_secret(keyed, data, &mut out)?;
    Ok(out)
}

/// Algorithms 4 and 5: `/U` as revisions 2 to 4 compute it under `key`,
/// and how many of its bytes a check compares (32 for revision 2, 16
/// after).
fn rc4_era_user_entry(handler: &Standard<'_>, key: &FileKey) -> Result<(Buffer, usize), Error> {
    if handler.revision == Revision::R2 {
        return Ok((rc4_round(key.bytes(), 0, &PADDING)?, ENTRY_RC4_ERA));
    }
    let mut digest = SecretBox::<[u8; 16]>::default();
    md5(&[&PADDING, handler.identifier], digest.expose_secret_mut())?;
    let mut data = rc4_round(key.bytes(), 0, digest.expose_secret())?;
    for round in 1..=19 {
        data = rc4_round(key.bytes(), round, data.expose_secret())?;
    }
    Ok((data, 16))
}

/// Algorithm 3, steps a to d: the RC4 key the owner's password encrypts
/// `/O` under.
fn owner_rc4_key(handler: &Standard<'_>, owner: &[u8]) -> Result<FileKey, Error> {
    let length = rc4_era_length(handler)?;
    let owner = padded(owner);
    let mut digest = SecretBox::<[u8; 16]>::default();
    md5(&[owner.expose_secret()], digest.expose_secret_mut())?;
    if handler.revision >= Revision::R3 {
        fifty_md5(&mut digest, 16)?;
    }
    Ok(FileKey::of(
        digest.expose_secret().get(..length).unwrap_or_default(),
    ))
}

/// Algorithm 6: whether `padded`, a padded password, is the user's, and
/// the file key it derives.
fn rc4_era_user(handler: &Standard<'_>, padded: &[u8; 32]) -> Result<Option<FileKey>, Error> {
    let key = rc4_era_file_key(handler, padded)?;
    let (computed, compared) = rc4_era_user_entry(handler, &key)?;
    let stored = entry(handler.user, compared, "/U", handler.revision)?;
    let computed = computed.expose_secret().get(..compared).unwrap_or_default();
    Ok(secret::equal(computed, stored).then_some(key))
}

/// Algorithms 6 and 7 for revisions 2 to 4.
fn rc4_era(handler: &Standard<'_>, password: &[u8]) -> Result<Authentication, Error> {
    // Algorithm 7: the owner's password decrypts `/O` to the user's.
    let owner_key = owner_rc4_key(handler, password)?;
    let mut user = Buffer::from(entry(handler.owner, ENTRY_RC4_ERA, "/O", handler.revision)?);
    let rounds: &[u8] = if handler.revision == Revision::R2 {
        &[0]
    } else {
        &[
            19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
        ]
    };
    for &round in rounds {
        user = rc4_round(owner_key.bytes(), round, user.expose_secret())?;
    }
    let user_padded = padded(user.expose_secret());
    let owned = rc4_era_user(handler, user_padded.expose_secret())?;
    if let Some(key) = owned {
        return Ok(Authentication::Opened {
            authority: Authority::Owner,
            key,
        });
    }
    let password = padded(password);
    Ok(match rc4_era_user(handler, password.expose_secret())? {
        Some(key) => Authentication::Opened {
            authority: Authority::User,
            key,
        },
        None => Authentication::Refused,
    })
}

/// SHA-256, by the cryptography standard's name for it: the digest ISO
/// 32000-2 fixes for revisions 5 to 7's hash (Algorithms 2.A and 2.B) and
/// the public-key handler's AES-256 key (section 7.6.5.3).
fn sha256() -> MessageDigest {
    policy::Digest::Sha256.message_digest()
}

/// The SHA-2 of Algorithm 2.B, step d, that `which` (0, 1, 2) names:
/// SHA-256, SHA-384 or SHA-512.
fn sha2(which: u32) -> MessageDigest {
    match which {
        0 => sha256(),
        1 => policy::Digest::Sha384.message_digest(),
        _ => policy::Digest::Sha512.message_digest(),
    }
}

/// Algorithm 2.B: the hash of `password`, `salt` and `user` (`/U`'s 48
/// bytes when the owner's password is checked, nothing otherwise); for
/// revision 5 one SHA-256 alone. Every round's digest, key, IV, input and
/// output is held in secret memory made once before the rounds -- the
/// digests, key and IV in boxes of their longest, the input and output,
/// whose length the password's sets, in buffers with room for every round
/// -- and the hash handed back in a box.
fn hardened(
    revision: Revision,
    password: &[u8],
    salt: &[u8],
    user: &[u8],
) -> Result<SecretBox<[u8; KEY]>, ErrorStack> {
    let mut hash = SecretBox::<[u8; KEY]>::default();
    primitives::digest(sha256(), &[password, salt, user], hash.expose_secret_mut())?;
    if revision == Revision::R5 {
        return Ok(hash);
    }
    // The digest of the round before, of 32, 48 or 64 bytes, and the
    // next: two boxes of the largest, swapped each round.
    let mut digest = SecretBox::<[u8; SHA_MOST]>::default();
    let mut next = SecretBox::<[u8; SHA_MOST]>::default();
    let mut length = KEY;
    for (into, from) in digest
        .expose_secret_mut()
        .iter_mut()
        .zip(hash.expose_secret())
    {
        *into = *from;
    }
    let unit = password.len() + SHA_MOST + user.len();
    let mut repeated = Buffer::with_capacity(64 * unit);
    let mut encrypted = Buffer::with_capacity(64 * unit + 2 * BLOCK);
    let mut key = SecretBox::<[u8; primitives::AES_128_KEY]>::default();
    let mut iv = SecretBox::<[u8; BLOCK]>::default();
    let mut round: u32 = 0;
    loop {
        let state = digest.expose_secret().get(..length).unwrap_or_default();
        repeated.clear();
        for _ in 0..64 {
            repeated.extend_from_slice(password);
            repeated.extend_from_slice(state);
            repeated.extend_from_slice(user);
        }
        key.expose_secret_mut()
            .copy_from_slice(state.get(..16).unwrap_or(&[0; 16]));
        iv.expose_secret_mut()
            .copy_from_slice(state.get(16..32).unwrap_or(&[0; 16]));
        primitives::encrypt_aes_128_cbc_unpadded(
            key.expose_secret(),
            iv.expose_secret(),
            repeated.expose_secret(),
            &mut encrypted,
        )?;
        let output = encrypted.expose_secret();
        // The first 16 bytes as a big-endian number, modulo 3: as 256 is 1
        // modulo 3, their sum modulo 3.
        let which = output
            .get(..16)
            .unwrap_or_default()
            .iter()
            .map(|&byte| u32::from(byte))
            .sum::<u32>()
            % 3;
        let algorithm = sha2(which);
        length = algorithm.size();
        let into = next
            .expose_secret_mut()
            .get_mut(..length)
            .unwrap_or_default();
        primitives::digest(algorithm, &[output], into)?;
        std::mem::swap(&mut digest, &mut next);
        round += 1;
        let last = u32::from(output.last().copied().unwrap_or(0));
        if round >= 64 && last <= round - 32 {
            break;
        }
    }
    hash.expose_secret_mut()
        .copy_from_slice(digest.expose_secret().get(..KEY).unwrap_or(&[0; KEY]));
    Ok(hash)
}

/// The permissions `asked` as `/P` is written: the bits a writer chooses
/// as asked, the others as Table 22 fixes them.
fn written_permissions(asked: i32) -> i32 {
    let bits = (u32::from_le_bytes(asked.to_le_bytes()) & PERMISSIONS_CHOSEN) | PERMISSIONS_SET;
    i32::from_le_bytes(bits.to_le_bytes())
}

/// The permissions' block of Algorithm 10, steps a to d, before its random
/// bytes.
fn permissions_block(permissions: i32, encrypt_metadata: bool) -> [u8; BLOCK] {
    let mut block = [0; BLOCK];
    block[..4].copy_from_slice(&permissions.to_le_bytes());
    block[4..8].copy_from_slice(&[0xff; 4]);
    block[8] = if encrypt_metadata { b'T' } else { b'F' };
    block[9..12].copy_from_slice(PERMISSIONS_MARKER);
    block
}

/// Algorithm 13: whether `/Perms` decrypts under `key` to the permissions
/// and the marker of the dictionary, and says nothing the dictionary
/// downgrades: a byte 8 other than `F` (metadata encrypted) under a
/// dictionary whose `/EncryptMetadata` is false is refused, as metadata
/// left plain by a changed dictionary would be read as the document's;
/// `F` under a dictionary that encrypts the metadata is taken, as PDFium
/// takes it, since writers in use write it so and it weakens nothing.
fn permissions_hold(handler: &Standard<'_>, key: &[u8; KEY]) -> Result<bool, Error> {
    let sealed = entry(
        handler.permissions_sealed,
        BLOCK,
        "/Perms",
        handler.revision,
    )?;
    let mut block = [0; BLOCK];
    block.copy_from_slice(sealed);
    let opened = primitives::decrypt_permissions(key, &block)?;
    let expected = permissions_block(handler.permissions, handler.encrypt_metadata);
    let downgraded = opened.get(8) != Some(&b'F') && !handler.encrypt_metadata;
    Ok(opened.get(..4) == expected.get(..4)
        && opened.get(9..12) == expected.get(9..12)
        && !downgraded)
}

/// Algorithm 2.A for revisions 5 to 7: the owner's password checked first
/// against `/O`, then a user's against `/U`; the file key decrypted from
/// `/OE` or `/UE`, then `/Perms` checked under it.
fn aes_256_era(handler: &Standard<'_>, password: &[u8]) -> Result<Authentication, Error> {
    let revision = handler.revision;
    let password = password.get(..PASSWORD_MOST).unwrap_or(password);
    let owner = entry(handler.owner, ENTRY, "/O", revision)?;
    let user = entry(handler.user, ENTRY, "/U", revision)?;
    let checks = [
        (Authority::Owner, owner, user, handler.owner_key, "/OE"),
        (Authority::User, user, &[][..], handler.user_key, "/UE"),
    ];
    for (authority, stored, udata, sealed_key, name) in checks {
        let (hashed, salts) = stored.split_at(KEY);
        let (validation, key_salt) = salts.split_at(SALT);
        let computed = hardened(revision, password, validation, udata)?;
        if !secret::equal(computed.expose_secret(), hashed) {
            continue;
        }
        let intermediate = hardened(revision, password, key_salt, udata)?;
        let mut sealed = [0; KEY];
        sealed.copy_from_slice(entry(sealed_key, KEY, name, revision)?);
        let key = FileKey::opened(|bytes| {
            primitives::decrypt_file_key(intermediate.expose_secret(), &sealed, bytes)
        })?;
        // `/Perms` is ISO 32000-2's, revision 6's and after; revision 5,
        // Adobe's extension, is read without it, as its readers read it.
        let held = revision == Revision::R5
            || key
                .aes_256()
                .map_or(Ok(false), |bytes| permissions_hold(handler, bytes))?;
        return Ok(if held {
            Authentication::Opened { authority, key }
        } else {
            Authentication::PermissionsForged
        });
    }
    Ok(Authentication::Refused)
}

/// What `password` opens of a document whose standard security handler is
/// `handler`: a password of revisions 2 to 4 in `PDFDocEncoding`, of 5 to 7
/// in UTF-8 after SASLprep (RFC 4013), each as many bytes as the person
/// gave -- longer ones are cut as the revision cuts them.
///
/// # Errors
///
/// [`Error::Malformed`] where an entry the revision needs is short, and
/// [`Error::Library`] where OpenSSL refused: RC4 without the legacy
/// provider.
pub fn authenticate(handler: &Standard<'_>, password: &[u8]) -> Result<Authentication, Error> {
    if handler.revision.is_aes_256() {
        aes_256_era(handler, password)
    } else {
        rc4_era(handler, password)
    }
}

/// The digest a public-key handler derives its file key with (section
/// 7.6.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientsDigest {
    /// SHA-1, for keys of RC4 and AES-128.
    Sha1,
    /// SHA-256, for AES-256's.
    Sha256,
}

/// A public-key handler's file key: the digest of the `seed` a recipient's
/// envelope holds, the bytes of every recipient's envelope (`/Recipients`,
/// in order), and four bytes of `0xff` where `/EncryptMetadata` is false;
/// its first `length` bytes (5 to 32).
///
/// # Errors
///
/// [`Error::Malformed`] for a length outside 5 to the digest's, and
/// [`Error::Library`] where OpenSSL refused.
pub fn recipients_file_key(
    seed: &[u8; SEED],
    recipients: &[&[u8]],
    encrypt_metadata: bool,
    digest: RecipientsDigest,
    length: usize,
) -> Result<FileKey, Error> {
    let (algorithm, most) = match digest {
        RecipientsDigest::Sha1 => (MessageDigest::sha1(), 20),
        RecipientsDigest::Sha256 => (sha256(), KEY),
    };
    if !(5..=most).contains(&length) {
        return Err(Error::RecipientsLength(length));
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(recipients.len() + 2);
    parts.push(seed);
    parts.extend(recipients.iter().copied());
    if !encrypt_metadata {
        parts.push(&[0xff; 4]);
    }
    let mut digest = SecretBox::<[u8; SHA_MOST]>::default();
    let into = digest
        .expose_secret_mut()
        .get_mut(..algorithm.size())
        .unwrap_or_default();
    primitives::digest(algorithm, &parts, into)?;
    Ok(FileKey::of(
        digest.expose_secret().get(..length).unwrap_or_default(),
    ))
}

/// A crypt filter's method (`/CFM`, and `/V` 1 and 2's RC4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// RC4 under each object's key (`/V2`): read alone.
    Rc4,
    /// AES-128-CBC under each object's key (`/AESV2`): read alone.
    AesV2,
    /// AES-256-CBC under the file key (`/AESV3`).
    AesV3,
    /// AES-256-GCM under the file key (`/AESV4`, ISO/TS 32003).
    AesV4,
}

/// Algorithm 1: object `number`, generation `generation`'s key under the
/// file key, the AES salt `sAlT` added for `AESV2`: at most 16 bytes,
/// held in a secret's room.
fn object_key(
    key: &FileKey,
    number: u32,
    generation: u16,
    aes: bool,
) -> Result<(SecretBox<[u8; 16]>, usize), ErrorStack> {
    let number = number.to_le_bytes();
    let generation = generation.to_le_bytes();
    let salt: &[u8] = if aes { b"sAlT" } else { &[] };
    let mut digest = SecretBox::<[u8; 16]>::default();
    md5(
        &[
            key.bytes(),
            number.get(..3).unwrap_or_default(),
            &generation,
            salt,
        ],
        digest.expose_secret_mut(),
    )?;
    Ok((digest, (key.len() + 5).min(16)))
}

/// AES-CBC's IV, the first block of `data`, and what follows it.
fn split_iv(data: &[u8]) -> Result<([u8; BLOCK], &[u8]), Undecrypted> {
    let (iv, sealed) = data.split_at_checked(BLOCK).ok_or(Undecrypted)?;
    let mut block = [0; BLOCK];
    block.copy_from_slice(iv);
    Ok((block, sealed))
}

/// `sealed` opened with AES-256-GCM under `key`: its first 12 bytes the
/// nonce, its last 16 the tag (ISO/TS 32003), written after what `out`
/// holds; where it does not open, nothing is written.
fn open_gcm(key: &[u8; KEY], sealed: &[u8], out: &mut Vec<u8>) -> Result<(), Undecrypted> {
    let (nonce, rest) = sealed.split_at_checked(NONCE).ok_or(Undecrypted)?;
    let body_length = rest.len().checked_sub(TAG).ok_or(Undecrypted)?;
    let (body, tag) = rest.split_at(body_length);
    let base = out.len();
    let opened = (|| {
        let cipher = Cipher::aes_256_gcm()?;
        let mut context = CipherCtx::new()?;
        context.decrypt_init(Some(&cipher), Some(key), Some(nonce))?;
        context.set_tag(tag)?;
        context.cipher_update_vec(body, out)?;
        context.cipher_final_vec(out)
    })();
    if opened.is_err() {
        // Nothing unchecked is handed out.
        out.get_mut(base..).unwrap_or_default().fill(0);
        out.truncate(base);
        return Err(Undecrypted);
    }
    Ok(())
}

/// `data`, a string or a stream of object `number` of generation
/// `generation`, decrypted by `method` under `key`, written after what
/// `out` holds.
///
/// # Errors
///
/// [`Undecrypted`] where it is no ciphertext of the key: too short for its
/// IV or nonce, its padding none, its tag wrong, or its key too short for
/// AES.
pub fn decrypt(
    key: &FileKey,
    method: Method,
    number: u32,
    generation: u16,
    data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Undecrypted> {
    match method {
        Method::Rc4 => {
            let (object, length) =
                object_key(key, number, generation, false).map_err(|_| Undecrypted)?;
            let object = object.expose_secret().get(..length).unwrap_or_default();
            primitives::decrypt_rc4(object, data, out).map_err(|_| Undecrypted)
        }
        Method::AesV2 => {
            let (object, length) =
                object_key(key, number, generation, true).map_err(|_| Undecrypted)?;
            let (iv, sealed) = split_iv(data)?;
            if length != primitives::AES_128_KEY {
                return Err(Undecrypted);
            }
            decrypt_cbc_or_empty(
                sealed,
                |into| primitives::decrypt_aes_128_cbc(object.expose_secret(), &iv, sealed, into),
                out,
            )
        }
        Method::AesV3 => {
            let aes = key.aes_256().ok_or(Undecrypted)?;
            let (iv, sealed) = split_iv(data)?;
            decrypt_cbc_or_empty(
                sealed,
                |into| primitives::decrypt_aes_256_cbc(aes, &iv, sealed, into),
                out,
            )
        }
        Method::AesV4 => {
            let aes = key.aes_256().ok_or(Undecrypted)?;
            open_gcm(aes, data, out)
        }
    }
}

/// An AES-CBC string's or stream's decryption by `run`, where nothing
/// follows its IV an empty one: what writers make of an empty string
/// (pdf.js and qpdf read it so). Where it fails -- its padding none --,
/// what it wrote of `out` is wiped and cut, as an AES-GCM one's is:
/// nothing of a ciphertext that did not decrypt is handed out.
fn decrypt_cbc_or_empty(
    sealed: &[u8],
    run: impl FnOnce(&mut Vec<u8>) -> Result<(), ErrorStack>,
    out: &mut Vec<u8>,
) -> Result<(), Undecrypted> {
    if sealed.is_empty() {
        return Ok(());
    }
    let base = out.len();
    run(out).map_err(|_| {
        out.get_mut(base..).unwrap_or_default().fill(0);
        out.truncate(base);
        Undecrypted
    })
}

/// A crypt filter's method atomos writes: AES-256 alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writing {
    /// AES-256-CBC (`/AESV3`), revision 6's.
    AesV3,
    /// AES-256-GCM (`/AESV4`), ISO/TS 32003's revision 7.
    AesV4,
}

/// `plain`, a string or a stream, encrypted by `method` under `key`, a
/// fresh random IV or nonce before it, written after what `out` holds.
///
/// # Errors
///
/// [`Error::NotAes256`] for a key of an older handler, [`Error::Unrandom`]
/// where no IV could be made, and [`Error::Library`] where OpenSSL refused.
pub fn encrypt(
    key: &FileKey,
    method: Writing,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let aes = key.aes_256().ok_or(Error::NotAes256(key.len()))?;
    match method {
        Writing::AesV3 => {
            let iv = random::public_array::<BLOCK>()?;
            out.extend_from_slice(&iv);
            primitives::encrypt_aes_256_cbc(aes, &iv, plain, out)?;
        }
        Writing::AesV4 => {
            let nonce = random::public_array::<NONCE>()?;
            out.extend_from_slice(&nonce);
            let cipher = Cipher::aes_256_gcm()?;
            let mut context = CipherCtx::new()?;
            context.encrypt_init(Some(&cipher), Some(aes), Some(&nonce))?;
            context.cipher_update_vec(plain, out)?;
            context.cipher_final_vec(out)?;
            let mut tag = [0; TAG];
            context.tag(&mut tag)?;
            out.extend_from_slice(&tag);
        }
    }
    Ok(())
}

/// Revision 6's entries of an encryption dictionary for a document
/// encrypted under a file key (Algorithms 8 to 10): what atomos writes
/// when a person sets or changes a password. Its `Debug` shows none of
/// them.
#[derive(Clone, PartialEq, Eq)]
pub struct Protection {
    /// `/P`: the permissions asked, with Table 22's fixed bits, as
    /// `/Perms` seals them.
    pub permissions: i32,
    /// `/O`.
    pub owner: [u8; ENTRY],
    /// `/U`.
    pub user: [u8; ENTRY],
    /// `/OE`.
    pub owner_key: [u8; KEY],
    /// `/UE`.
    pub user_key: [u8; KEY],
    /// `/Perms`.
    pub permissions_sealed: [u8; BLOCK],
}

impl std::fmt::Debug for Protection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Protection(withheld)")
    }
}

/// One password's hash and salts, and the file key under its intermediate
/// key (Algorithm 8 or 9).
fn protected_by(
    password: &[u8],
    user: &[u8],
    key: &[u8; KEY],
) -> Result<([u8; ENTRY], [u8; KEY]), Error> {
    let password = password.get(..PASSWORD_MOST).unwrap_or(password);
    let salts = random::public_array::<{ 2 * SALT }>()?;
    let (validation, key_salt) = salts.split_at(SALT);
    let mut entry = [0; ENTRY];
    let validated = hardened(Revision::R6, password, validation, user)?;
    entry[..KEY].copy_from_slice(validated.expose_secret());
    entry[KEY..].copy_from_slice(&salts);
    let intermediate = hardened(Revision::R6, password, key_salt, user)?;
    let mut sealed = [0; KEY];
    primitives::encrypt_file_key(intermediate.expose_secret(), key, &mut sealed)?;
    Ok((entry, sealed))
}

/// A new protection: a fresh file key, [`FileKey::generate`]'s, and
/// revision 6's entries sealing it, opened by the user's password `user`
/// and the owner's `owner` (each UTF-8 after SASLprep, cut at 127 bytes),
/// with the permissions `permissions` -- the bits Table 22 fixes set as it
/// fixes them, bit 13 among them, as atomos writes no MAC -- and
/// `/EncryptMetadata` as `encrypt_metadata`.
///
/// It takes no key: a document whose password is set, changed or removed
/// is written anew, every string and stream under the new key (or plain),
/// never as an incremental update. An update keeps the earlier revision's
/// encryption dictionary in the file (ISO 32000-2 section 7.5.6), so the
/// old password would still open the key that update's content was
/// encrypted under. An edit that keeps the document's protection appends
/// under the key it was opened with, and writes no new entries.
///
/// # Errors
///
/// [`Error::Unrandom`] where no key or salt could be made, and
/// [`Error::Library`] where OpenSSL refused.
pub fn protect(
    user: &[u8],
    owner: &[u8],
    permissions: i32,
    encrypt_metadata: bool,
) -> Result<(FileKey, Protection), Error> {
    let key = FileKey::generate()?;
    // A generated key is AES-256's, all of its box.
    let aes = key.bytes.expose_secret();
    let (user_entry, user_key) = protected_by(user, &[], aes)?;
    let (owner_entry, owner_key) = protected_by(owner, &user_entry, aes)?;
    let permissions = written_permissions(permissions);
    let mut block = permissions_block(permissions, encrypt_metadata);
    random::public(&mut block[12..])?;
    let permissions_sealed = primitives::encrypt_permissions(aes, &block)?;
    let protection = Protection {
        permissions,
        owner: owner_entry,
        user: user_entry,
        owner_key,
        user_key,
        permissions_sealed,
    };
    Ok((key, protection))
}

#[cfg(test)]
mod tests {
    use atomos_openssl::error::ErrorStack;

    use super::{
        Error, FileKey, Method, Revision, Standard, Writing, decrypt, encrypt, prepare, protect,
        rc4_era_length,
    };

    /// A revision 3 handler of a file key `key_length` bytes long.
    fn handler(key_length: usize) -> Standard<'static> {
        Standard {
            revision: Revision::R3,
            key_length,
            owner: &[],
            user: &[],
            owner_key: &[],
            user_key: &[],
            permissions: -4,
            permissions_sealed: &[],
            encrypt_metadata: true,
            identifier: &[],
        }
    }

    /// Verifies: REQ-PDF-216 (a key length revisions 3 and 4 do not allow
    /// is refused). Technique: boundary values (4, 5, 16 and 17 bytes).
    /// Oracle: ISO 32000-2 7.6.4.3, `/Length` 40 to 128 bits.
    #[test]
    fn a_key_length_beyond_5_to_16_bytes_is_malformed() {
        for (length, holds) in [(4, false), (5, true), (16, true), (17, false)] {
            let said = rc4_era_length(&handler(length));
            assert_eq!(said.is_ok(), holds, "{length}");
            if !holds {
                assert!(
                    matches!(
                        said,
                        Err(Error::Malformed {
                            entry: "/Length",
                            ..
                        })
                    ),
                    "{length}"
                );
            }
        }
    }

    /// Verifies: REQ-PDF-218 (AES-128 is run under a 16-byte object key
    /// alone, and an IV with no ciphertext is the empty string). Technique:
    /// boundary values (a 5-byte file key under `AESV2`; exactly one block).
    /// Oracle: ISO 32000-2 7.6.3.2, Algorithm 1 (`n + 5` bytes, at most 16)
    /// and 7.6.3.3 (the IV first, then the padded ciphertext).
    #[test]
    fn a_short_key_under_aes_opens_nothing_and_a_lone_iv_opens_empty() {
        let short = FileKey::of(&[1; 5]);
        let mut out = Vec::new();
        assert!(decrypt(&short, Method::AesV2, 1, 0, &[0; 32], &mut out).is_err());
        assert_eq!(out, b"");
        let key = FileKey::generate().expect("a key");
        decrypt(&key, Method::AesV3, 1, 0, &[0; 16], &mut out).expect("a lone IV");
        assert_eq!(out, b"");
    }

    /// Verifies: REQ-PDF-218 (a string or stream that does not decrypt
    /// hands out nothing of what it decrypted). Technique: fault injection
    /// (two blocks whose last decrypts to a zero byte, never PKCS #7
    /// padding, after the first was written). Oracle: RFC 5652 section
    /// 6.3's padding, and the GCM path's rule.
    #[test]
    fn a_cbc_string_whose_padding_is_none_leaves_the_output_as_it_was() {
        let key = FileKey::generate().expect("a key");
        let mut sealed = Vec::new();
        encrypt(&key, Writing::AesV3, &[0; 32], &mut sealed).expect("encrypted");
        // The IV and the two blocks of zeros, without the padding block.
        let unpadded = sealed.get(..48).expect("three blocks");
        let mut out = b"kept".to_vec();
        assert!(decrypt(&key, Method::AesV3, 1, 0, unpadded, &mut out).is_err());
        assert_eq!(out, b"kept");
    }

    /// Verifies: REQ-PDF-218 (OpenSSL's refusal is said as the library's,
    /// and preparing twice is harmless). Technique: fault injection (an
    /// error stack handed in). Oracle: decision 0074 (the crate hands no
    /// type of the binding on).
    #[test]
    fn openssl_s_refusal_is_said_as_the_library_s_and_prepare_holds() {
        prepare().expect("the legacy provider");
        prepare().expect("again");
        let said = Error::from(ErrorStack::get());
        assert!(matches!(said, Error::Library { .. }));
        assert!(
            said.to_string()
                .starts_with("OpenSSL refused PDF's cryptography")
        );
    }

    /// Verifies: REQ-PDF-222 (no secret is shown). Technique: error guessing
    /// (a key, a handler and sealed entries formatted). Oracle: the
    /// crate's secrets rule (C-SECRETS): the password's and the key's
    /// bytes appear nowhere.
    #[test]
    fn what_holds_a_secret_shows_none_of_it() {
        let key = FileKey::of(&[0xab; 32]);
        assert!(!key.is_empty());
        assert_eq!(format!("{key:?}"), "FileKey(32 bytes, withheld)");
        let mut shown = handler(16);
        shown.owner = b"secret-owner";
        assert_eq!(
            format!("{shown:?}"),
            "Standard { revision: R3, permissions: -4, .. }"
        );
        let (_, sealed) = protect(b"u", b"o", -4, true).expect("sealed");
        assert_eq!(format!("{sealed:?}"), "Protection(withheld)");
        assert_eq!(Revision::of(7), Some(Revision::R7));
        assert_eq!(Revision::of(8), None);
    }
}
