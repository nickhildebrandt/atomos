// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Encrypted documents (ISO 32000-2 section 7.6, ISO/TS 32003): the
//! encryption dictionary read, the security handler it names, and the
//! strings and streams decrypted as the document is read. Every key is
//! derived and every byte decrypted by `atomos-cryptography`'s PDF module
//! (decision 0254 section 4, the policy's EX-10), on OpenSSL's primitives.
//!
//! # When a document is encrypted
//!
//! One rule, for a document whose cross-reference chain was read and for
//! one the repair rebuilt alike: the trailers are looked at
//! newest first -- each section's of the chain, or every trailer the
//! repair's scan found -- and the first whose `/Encrypt` resolves to a
//! dictionary makes the document encrypted with it. An update's trailer
//! repeats every entry of the one before it (section 7.5.6), so an update
//! whose trailer lacks `/Encrypt` does not make an encrypted original
//! plain. An `/Encrypt` that resolves to null -- the null object, or a
//! reference to a number no object header of the file has, which section
//! 7.3.10 makes null -- encrypts nothing, said as [`Code::EncryptionNull`];
//! one that resolves to anything else refuses the document, an object the
//! file holds that does not read (cut short, or past the budget) among it.
//!
//! # What is decrypted
//!
//! Every string and stream of every indirect object, by the crypt filter
//! the document names for strings (`/StrF`), streams (`/StmF`) and
//! embedded files (`/EFF`), or a stream's own `/Crypt` filter; except, as
//! section 7.6.2 has it, the encryption dictionary's own strings, the
//! `/Contents` of a signature's dictionary and of a document timestamp's
//! (`/Type /Sig`, `/Type /DocTimeStamp`), whose digest leaves it out, the
//! strings of the trailer and of a cross-reference stream, the members of
//! an object stream (the object stream itself is decrypted), and the
//! metadata streams of a document whose `/EncryptMetadata` is false.
//!
//! # What an attacker may change
//!
//! RC4 and AES-CBC authenticate nothing, and a document may name a plain
//! crypt filter (`/Identity`) for any stream: an attacker who cannot read
//! an encrypted document can still change it, or add plain content beside
//! the encrypted (Muller et al., "Practical Decryption exFiltration",
//! 2019). So a stream plain by its own `/Crypt` filter in a document whose
//! streams are encrypted is said ([`Code::EncryptionMixed`]), a string or
//! stream that does not decrypt -- plain bytes where ciphertext belongs,
//! or ciphertext changed -- is left out ([`Code::DecryptionFailed`]), and
//! nothing of a document is ever fetched or submitted by the engine
//! itself. A plain string that happens to decrypt cannot be told from
//! ciphertext under RC4 or AES-CBC; AES-GCM (ISO/TS 32003) refuses it.

mod dictionary;
mod password;

use atomos_cryptography::pdf::{
    self as cryptography, Authentication, Authority, FileKey, Method, Protection, RecipientsDigest,
    Revision, Standard,
};
use atomos_password_policy::preparation::Refusal;
use atomos_secret::{SecretBox, SecretString};

use crate::context::Context;
use crate::diagnostic::{Code, Diagnostic};
use crate::error::{Error, Locked, SecurityHandler};
use crate::object::keys::{EMBEDDED_FILE, IDENTITY, METADATA, SUBTYPE, TYPE, XML, XREF};
use crate::object::{Dictionary, Name, ObjectIdentifier, String};

pub use dictionary::{CryptFilter, EncryptionDictionary, Handler, Unsupported};

/// What opens an encrypted document. Its `Debug` names the kind alone,
/// never the password or the seed. A password and a seed are lent in
/// `atomos-secret`'s types (decision 0156), so that whoever hands one
/// holds it in secret memory.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// The empty password: the one a document is opened with before
    /// anybody is asked. It holds nothing secret.
    Empty,
    /// A password as the person typed it. Revisions 2 to 4 read it in
    /// `PDFDocEncoding`, 5 to 7 in UTF-8 after SASLprep (RFC 4013); where
    /// that form opens nothing, the password's UTF-8 as it was typed is
    /// tried as well, as the document's writer may have taken it so
    /// (qpdf 12 writes revision 6 without SASLprep), said as
    /// [`Code::PasswordUnprepared`].
    Password(&'a SecretString),
    /// The seed a recipient's private key opened from the document's
    /// envelope (a public-key handler, section 7.6.5), and the permissions
    /// the envelope holds beside it.
    Recipient {
        /// The seed: the envelope's first 20 bytes. It alone gives the
        /// file key.
        seed: &'a SecretBox<[u8; cryptography::SEED]>,
        /// The permissions: the envelope's next 4 bytes, most significant
        /// first.
        permissions: u32,
    },
}

impl std::fmt::Debug for Unlock<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "Empty",
            Self::Password(_) => "Password(withheld)",
            Self::Recipient { .. } => "Recipient(withheld)",
        })
    }
}

/// What the person who opened an encrypted document may do, as its
/// handler says (Table 22): the owner may do everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions {
    /// Who the password showed the reader to be.
    pub authority: Authority,
    /// `/P`, or the envelope's permissions, as bits.
    pub bits: u32,
}

impl Permissions {
    /// Whether the bit numbered `bit` (from 1, as Table 22 numbers them)
    /// is granted -- always, to the owner.
    #[must_use]
    pub fn grants(self, bit: u8) -> bool {
        self.authority == Authority::Owner
            || bit
                .checked_sub(1)
                .and_then(|shift| 1_u32.checked_shl(u32::from(shift)))
                .is_some_and(|mask| self.bits & mask != 0)
    }
}

/// The room a decryption is given beyond its input, for a string and a
/// stream alike: a block of AES, which a decryption writes into before it
/// trims the padding.
pub(crate) const DECRYPTION_ROOM: usize = 32;

/// An encrypted document's state, once a password or a recipient's seed
/// opened it: the file key and the crypt filters, consulted by every
/// string and stream read.
pub(crate) struct Security {
    /// The file key; none where the document opened without one: its
    /// strings and streams plain by its crypt filters, its embedded files
    /// alone encrypted (what an authentication event of `/EFOpen` is
    /// for), opened with the empty password.
    key: Option<FileKey>,
    strings: CryptFilter,
    streams: CryptFilter,
    embedded_files: CryptFilter,
    named: Vec<(Vec<u8>, CryptFilter)>,
    encrypt_metadata: bool,
    dictionary: Option<ObjectIdentifier>,
    permissions: Permissions,
    handler: Handler,
}

atomos_error::error! {
    /// Why atomos does not encrypt a document with the passwords given.
    #[derive(Debug)]
    pub enum Unprotected {
        /// A password SASLprep does not store, by the rule it breaks and the
        /// place, never the character.
        #[error("the password cannot be set: {0}")]
        Password(Refusal),
        /// The owner's password is empty and the user's is not: the empty
        /// password, which every reader tries before it asks, would open the
        /// document as its owner, past the user's password (qpdf writes no
        /// such document unless it is told `--allow-insecure`).
        #[error(
            "the owner's password is empty and the user's is not: the document would open as its owner without a password"
        )]
        OwnerEmpty,
        /// No key or salt could be made, or OpenSSL refused.
        #[error(transparent)]
        Cryptography(#[from] cryptography::Error),
    }
}

/// A new protection for a document encrypted with AES-256: a fresh file
/// key and revision 6's entries -- `/P`, `/O`, `/U`, `/OE`, `/UE` and
/// `/Perms` -- sealing it, opened by the user's password `user` (empty:
/// the document opens without asking) and the owner's `owner` (empty only
/// where the user's is), each prepared by SASLprep as a password being
/// set, with the permissions `permissions` (Table 22's fixed bits set as
/// it fixes them) and `/EncryptMetadata` as `encrypt_metadata`: what
/// `atomos-pdf-write` writes when a person adds or changes a password
/// (decision 0254 section 6, D-20261223-0640).
///
/// The document is then written anew under the returned key, never
/// updated incrementally: an update keeps the earlier encryption
/// dictionary (ISO 32000-2 section 7.5.6), which the old password would
/// still open. No key goes in, so none an opened document holds is ever
/// sealed again; a removed password is a plain copy, and an edit that
/// keeps the protection appends under
/// [`Document::file_key`](crate::document::Document::file_key) with the
/// entries it has.
///
/// # Errors
///
/// [`Unprotected::Password`] for a password SASLprep does not store,
/// [`Unprotected::OwnerEmpty`] for an owner's password that prepares to
/// nothing beside a user's that does not, and
/// [`Unprotected::Cryptography`] for no randomness or OpenSSL's refusal.
pub fn protect(
    user: &SecretString,
    owner: &SecretString,
    permissions: i32,
    encrypt_metadata: bool,
) -> Result<(FileKey, Protection), Unprotected> {
    let user = password::stored(user.expose_secret()).map_err(Unprotected::Password)?;
    let owner = password::stored(owner.expose_secret()).map_err(Unprotected::Password)?;
    if owner.expose_secret().is_empty() && !user.expose_secret().is_empty() {
        return Err(Unprotected::OwnerEmpty);
    }
    Ok(cryptography::protect(
        user.expose_secret(),
        owner.expose_secret(),
        permissions,
        encrypt_metadata,
    )?)
}

/// What a trailer's `/Encrypt` resolves to.
pub(crate) enum Named<'a> {
    /// A dictionary, with the first string of the trailer's `/ID`, held
    /// as the document holds it.
    Dictionary(Dictionary<'a>, Option<String<'a>>),
    /// Null: the null object, or a reference to no object.
    Null,
    /// Anything else: a number, a name, a string, an array, or a
    /// reference to a member of an object stream.
    Other,
}

/// The one rule of the module's documentation: what the trailers that
/// name `/Encrypt` resolve it to, `named` newest first, decides whether
/// the document is encrypted, and with which dictionary and identifier.
///
/// # Errors
///
/// [`Error::Encrypted`] where no trailer names a dictionary and one names
/// something that is neither a dictionary nor null.
pub(crate) fn decide<'a>(
    named: impl IntoIterator<Item = Named<'a>>,
    context: &Context,
) -> Result<Option<(Dictionary<'a>, Option<String<'a>>)>, Error> {
    let mut null = false;
    let mut other = false;
    for each in named {
        match each {
            Named::Dictionary(dictionary, identifier) => return Ok(Some((dictionary, identifier))),
            Named::Null => null = true,
            Named::Other => other = true,
        }
    }
    if other {
        return Err(Error::Encrypted(SecurityHandler::Other));
    }
    if null {
        context.record(Diagnostic::new(Code::EncryptionNull));
    }
    Ok(None)
}

/// The security handler of `dictionary` opened by `unlock`, with the
/// first string of the trailer's `/ID`, `identifier`.
///
/// # Errors
///
/// [`Error::Encrypted`] for a handler, a revision or a crypt filter atomos
/// does not read, and [`Error::Locked`] where `unlock` opens nothing.
pub(crate) fn open(
    dictionary: &Dictionary<'_>,
    identifier: &[u8],
    unlock: Unlock<'_>,
    context: &Context,
) -> Result<Security, Error> {
    let read = EncryptionDictionary::read(dictionary)
        .map_err(|unsupported| Error::Encrypted(unsupported.handler))?;
    // A document whose own crypt filters leave its strings plain and
    // encrypt its streams, or the other way round, holds plain content
    // nobody can tell from what its writer meant (`/Perms` seals neither).
    if (read.strings == CryptFilter::Identity) != (read.streams == CryptFilter::Identity) {
        context.record(Diagnostic::new(Code::EncryptionMixed));
    }
    let (key, permissions) = match (read.handler, unlock) {
        (Handler::Standard(revision), Unlock::Empty) => {
            standard(&read, revision, identifier, "", context)?
        }
        (Handler::Standard(revision), Unlock::Password(password)) => standard(
            &read,
            revision,
            identifier,
            password.expose_secret(),
            context,
        )?,
        (Handler::PublicKey, Unlock::Recipient { seed, permissions }) => (
            Some(recipient(&read, seed.expose_secret())?),
            Permissions {
                authority: Authority::User,
                bits: permissions,
            },
        ),
        (Handler::PublicKey, Unlock::Empty | Unlock::Password(_)) => {
            return Err(Error::Locked(Locked::RecipientNeeded));
        }
        (Handler::Standard(_), Unlock::Recipient { .. }) => {
            return Err(Error::Locked(Locked::PasswordNeeded));
        }
    };
    Ok(Security {
        key,
        strings: read.strings,
        streams: read.streams,
        embedded_files: read.embedded_files,
        named: read.filters,
        encrypt_metadata: read.encrypt_metadata,
        dictionary: dictionary.object_identifier(),
        permissions,
        handler: read.handler,
    })
}

/// The standard handler's file key, opened by `password`; none for a
/// document whose strings and streams are plain by its own crypt filters,
/// its embedded files alone encrypted (what an authentication event of
/// `/EFOpen` is for), opened with the empty password: it opens without
/// one, and its embedded files stay closed, each said where it is read.
fn standard(
    read: &EncryptionDictionary,
    revision: Revision,
    identifier: &[u8],
    password: &str,
    context: &Context,
) -> Result<(Option<FileKey>, Permissions), Error> {
    let handler = Standard {
        revision,
        key_length: read.key_length,
        owner: &read.owner,
        user: &read.user,
        owner_key: &read.owner_key,
        user_key: &read.user_key,
        permissions: read.permissions,
        permissions_sealed: &read.permissions_sealed,
        encrypt_metadata: read.encrypt_metadata,
        identifier,
    };
    let forms = password::forms(password, revision);
    for (index, form) in forms.iter().enumerate() {
        match cryptography::authenticate(&handler, form.expose_secret())
            .map_err(|_| Error::Encrypted(SecurityHandler::Standard))?
        {
            Authentication::Opened { authority, key } => {
                if index > 0 {
                    context.record(Diagnostic::new(Code::PasswordUnprepared));
                }
                return Ok((
                    Some(key),
                    Permissions {
                        authority,
                        bits: u32::from_ne_bytes(read.permissions.to_ne_bytes()),
                    },
                ));
            }
            Authentication::PermissionsForged => {
                return Err(Error::Locked(Locked::PermissionsForged));
            }
            Authentication::Refused => {}
        }
    }
    if password.is_empty()
        && read.strings == CryptFilter::Identity
        && read.streams == CryptFilter::Identity
    {
        return Ok((
            None,
            Permissions {
                authority: Authority::User,
                bits: u32::from_ne_bytes(read.permissions.to_ne_bytes()),
            },
        ));
    }
    Err(Error::Locked(if password.is_empty() {
        Locked::PasswordNeeded
    } else {
        Locked::PasswordRefused
    }))
}

/// A public-key handler's file key from the seed `seed` (section 7.6.5.3):
/// SHA-256 for AES-256's crypt filters, SHA-1 otherwise.
fn recipient(
    read: &EncryptionDictionary,
    seed: &[u8; cryptography::SEED],
) -> Result<FileKey, Error> {
    let aes_256 = matches!(
        read.streams,
        CryptFilter::Method(Method::AesV3 | Method::AesV4)
    );
    let (digest, length) = if aes_256 {
        (RecipientsDigest::Sha256, cryptography::KEY)
    } else {
        (RecipientsDigest::Sha1, read.key_length)
    };
    let recipients: Vec<&[u8]> = read.recipients.iter().map(Vec::as_slice).collect();
    let key =
        cryptography::recipients_file_key(seed, &recipients, read.encrypt_metadata, digest, length);
    key.map_err(|_| Error::Encrypted(SecurityHandler::PublicKey))
}

/// The kind of stream a stream's dictionary says it is, as far as its
/// decryption goes.
fn stream_kind(dictionary: &Dictionary<'_>) -> StreamKind {
    let kind = dictionary.get::<Name<'_>>(TYPE);
    match kind.as_deref() {
        Some(XREF) => StreamKind::CrossReference,
        Some(METADATA) if dictionary.get::<Name<'_>>(SUBTYPE).as_deref() == Some(XML) => {
            StreamKind::Metadata
        }
        Some(EMBEDDED_FILE) => StreamKind::EmbeddedFile,
        _ => StreamKind::Other,
    }
}

/// What decides a stream's crypt filter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    /// A cross-reference stream: never encrypted. The file's own are read
    /// as its sections, never through here: one an object refers to is
    /// plain content an attacker may have added, read and said.
    CrossReference,
    /// A metadata stream: plain where `/EncryptMetadata` is false.
    Metadata,
    /// An embedded file's stream: `/EFF`'s filter.
    EmbeddedFile,
    /// Any other: `/StmF`'s filter.
    Other,
}

impl Security {
    /// Who opened the document, and what the handler grants.
    pub(crate) fn permissions(&self) -> Permissions {
        self.permissions
    }

    /// The handler and its revision.
    pub(crate) fn handler(&self) -> Handler {
        self.handler
    }

    /// The file key, where a password or a recipient's seed opened one.
    pub(crate) fn key(&self) -> Option<&FileKey> {
        self.key.as_ref()
    }

    /// The crypt filter a string of object `object` is decrypted by: none
    /// for the encryption dictionary's own strings.
    pub(crate) fn string_filter(&self, object: ObjectIdentifier) -> CryptFilter {
        if self.dictionary == Some(object) {
            return CryptFilter::Identity;
        }
        self.strings
    }

    /// The crypt filter a stream of `dictionary` is decrypted by: its own
    /// `/Crypt` filter's, named `named` where the stream names one
    /// (section 7.4.10), else the one its kind takes; and whether the
    /// stream is plain by its own filter, or as a cross-reference stream
    /// an object refers to, in a document whose streams are encrypted --
    /// content mixed encrypted and plain, which is said.
    pub(crate) fn stream_filter(
        &self,
        dictionary: &Dictionary<'_>,
        named: Option<&[u8]>,
    ) -> (CryptFilter, bool) {
        if let Some(name) = named {
            let filter = if name == IDENTITY {
                CryptFilter::Identity
            } else {
                self.named
                    .iter()
                    .find(|(known, _)| known.as_slice() == name)
                    .map_or(CryptFilter::Unknown, |(_, filter)| *filter)
            };
            let mixed =
                filter == CryptFilter::Identity && matches!(self.streams, CryptFilter::Method(_));
            return (filter, mixed);
        }
        match stream_kind(dictionary) {
            StreamKind::CrossReference => (
                CryptFilter::Identity,
                matches!(self.streams, CryptFilter::Method(_)),
            ),
            StreamKind::Metadata if !self.encrypt_metadata => (CryptFilter::Identity, false),
            StreamKind::EmbeddedFile => (self.embedded_files, false),
            StreamKind::Metadata | StreamKind::Other => (self.streams, false),
        }
    }

    /// `data` of object `object` decrypted by `filter`, written after what
    /// `out` holds; whether it decrypted. A filter that names no method
    /// (`/Identity`) decrypts nothing and copies nothing: the caller reads
    /// the data as it is.
    pub(crate) fn decrypt(
        &self,
        filter: CryptFilter,
        object: ObjectIdentifier,
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), cryptography::Undecrypted> {
        let CryptFilter::Method(method) = filter else {
            return Err(cryptography::Undecrypted);
        };
        let Some(key) = &self.key else {
            return Err(cryptography::Undecrypted);
        };
        // Algorithm 1 takes the generation's low-order two bytes.
        let generation = u16::try_from(object.generation & 0xffff).unwrap_or_default();
        cryptography::decrypt(key, method, object.number, generation, data, out)
    }
}
