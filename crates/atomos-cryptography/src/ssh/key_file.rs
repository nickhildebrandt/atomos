// SPDX-License-Identifier: Apache-2.0

//! OpenSSH's own formats for an Ed25519 key: the line `authorized_keys` and
//! `known_hosts` take ([`public_line`]), and the private key file
//! `ssh-keygen` writes, unenciphered (`PROTOCOL.key` in OpenSSH's
//! documentation): written ([`written`]), its public line read off it
//! ([`public_of`]), and its key read whole ([`ed25519_of`]). The one writer
//! and the one reader of the file in atomos: the build's material and the
//! SSH host key agent's key alike. Structure, not cryptography but for the
//! one check that the key's seed is the key the file says; each field in
//! SSH's wire encoding, written and read by its one owner, [`super::wire`].

use atomos_secret::{Buffer, SecretBox, SecretString};

use super::wire::{self, Bounded, ED25519_TEXT, POINT, Reader, TooLong, Writer};
use crate::key::SEED;

atomos_error::error! {
    /// Why a private key file does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// It is not framed as OpenSSH frames a private key file.
        #[error("not an OpenSSH private key file")]
        NotAKeyFile,
        /// Its body does not decode.
        #[error("its body is not base64")]
        NotBase64,
        /// Its body does not start as OpenSSH's format does.
        #[error("not OpenSSH's key format")]
        NotOpenSsh,
        /// It holds no key, or more than one.
        #[error("it holds other than one key")]
        NotOneKey,
        /// A field is not as SSH's wire encoding writes one.
        #[error(transparent)]
        Malformed(#[from] wire::Error),
        /// It holds a key of another type than Ed25519, a security key's
        /// among them: a machine uses a kept key, and has no key to touch.
        #[error(
            "it holds no Ed25519 key of its own -- a key kept here is used by a machine, \
         with no security key to touch -- and a key signs in to a machine of atomos's \
         by Ed25519 alone (the owner's decision of 2026-12-24, D-20261224-0120-6)"
        )]
        NotEd25519,
        /// Its key is enciphered: a key a machine uses is kept unenciphered,
        /// and nothing asks a passphrase for it.
        #[error("its key is enciphered, and a key a machine uses is kept unenciphered")]
        Enciphered,
        /// Its private section's two check numbers differ: a file damaged.
        #[error("its private section's two check numbers differ")]
        Unchecked,
        /// Its key's fields do not agree: the public point after the type, the
        /// one in the private key's second half and the one its seed makes are
        /// not one point, or a field is not as long as Ed25519's.
        #[error("its key's public point is not the one its seed makes")]
        Disagreeing,
    }
}

/// The magic a key file's body starts with.
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// The armour's first line.
const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";

/// The armour's last line.
const END: &str = "-----END OPENSSH PRIVATE KEY-----";

/// The cipher and the derivation of an unenciphered key.
const NONE: &[u8; 4] = b"none";

/// The line `authorized_keys` takes of the Ed25519 key whose point is
/// `public`, its comment after it where it has one.
#[must_use]
pub fn public_line(public: &[u8; POINT], comment: &str) -> String {
    let encoded = crate::base64::encode(&wire::ed25519_blob(public));
    if comment.is_empty() {
        format!("{ED25519_TEXT} {encoded}")
    } else {
        format!("{ED25519_TEXT} {encoded} {comment}")
    }
}

/// The private key file of the Ed25519 key of `seed` and `public`,
/// unenciphered: the public blob, then the private section -- two copies of
/// one check number, `check`, the key, its comment, and padding to a block
/// of eight. Every buffer that holds the key is secret memory, made as long
/// as all it will hold, so that nothing is copied as it is written.
///
/// # Errors
///
/// [`TooLong`] where the comment is longer than SSH's wire encoding holds.
pub fn written(
    seed: &[u8; SEED],
    public: &[u8; POINT],
    comment: &str,
    check: [u8; 4],
) -> Result<SecretString, TooLong> {
    let said = Bounded::new("comment", comment.as_bytes())?;
    // The check numbers, the type, the public point, the seed and the
    // point, the comment, each string after its length, and at most seven
    // bytes of padding.
    let section_length =
        8 + (4 + wire::ED25519.len()) + (4 + POINT) + (4 + SEED + POINT) + (4 + comment.len()) + 7;
    let mut section_kept = Buffer::with_capacity(section_length);
    let section = &mut section_kept;
    let mut both = Buffer::with_capacity(SEED + POINT);
    both.extend_from_slice(seed);
    both.extend_from_slice(public);
    Writer::new(section)
        .bytes(&check)
        .bytes(&check)
        .string(wire::ED25519)
        .string(public)
        .string(Bounded::new("seed and point", both.expose_secret())?)
        .string(said);
    let mut pad = 1u8;
    while section.len() % 8 != 0 {
        section.push(pad);
        pad += 1;
    }

    // The magic, the cipher, the derivation and its options, the count, the
    // public blob and the section, each string after its length.
    let blob = wire::ed25519_blob(public);
    let file_length = MAGIC.len() + (4 + 4) * 2 + 4 + 4 + (4 + blob.len()) + (4 + section.len());
    let mut file_kept = Buffer::with_capacity(file_length);
    Writer::new(&mut file_kept)
        .bytes(MAGIC)
        .string(NONE)
        .string(NONE)
        .string(b"")
        .uint32(1)
        .string(Bounded::new("public key", &blob)?)
        .string(Bounded::new("private section", section.expose_secret())?);

    let encoded_kept = SecretString::from(crate::base64::encode(file_kept.expose_secret()));
    let encoded = encoded_kept.expose_secret();
    // The armour's lines, and a line break after each of 70 characters.
    let out_length = BEGIN.len() + END.len() + 2 + encoded.len() + encoded.len().div_ceil(70);
    let mut out = Buffer::with_capacity(out_length);
    out.extend_from_slice(BEGIN.as_bytes());
    out.push(b'\n');
    for line in encoded.as_bytes().chunks(70) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(END.as_bytes());
    out.push(b'\n');
    // ASCII throughout, so the text is borrowed from the buffer, never
    // copied out of secret memory but into the text's own.
    Ok(SecretString::from(
        String::from_utf8_lossy(out.expose_secret()).as_ref(),
    ))
}

/// The body of the key file `text`, unarmoured and decoded into secret
/// memory.
fn body(text: &str) -> Result<atomos_secret::Bytes, Error> {
    let body = text
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .ok_or(Error::NotAKeyFile)?;
    // Joined in secret memory made as long as all it will hold, so that no
    // copy of the key's text is left behind as it grows.
    let mut joined = Buffer::with_capacity(body.len());
    for word in body.split_whitespace() {
        joined.extend_from_slice(word.as_bytes());
    }
    // Whole words of a text: text still, borrowed and never copied.
    let joined = String::from_utf8_lossy(joined.expose_secret());
    crate::base64::decode_secret(&joined).map_err(|_| Error::NotBase64)
}

/// The head of a key file's body read by `reader`: its magic, its cipher --
/// returned --, its derivation and options, its count of keys, which is one,
/// and its public blob, an Ed25519 key's -- returned.
fn head<'a>(reader: &mut Reader<'a>) -> Result<(&'a [u8], &'a [u8]), Error> {
    if reader.bytes(MAGIC.len()) != Ok(MAGIC) {
        return Err(Error::NotOpenSsh);
    }
    let cipher = reader.string()?;
    reader.string()?;
    reader.string()?;
    if reader.uint32()? != 1 {
        return Err(Error::NotOneKey);
    }
    let blob = reader.string()?;
    if Reader::new(blob).string()? != wire::ED25519 {
        return Err(Error::NotEd25519);
    }
    Ok((cipher, blob))
}

/// The `authorized_keys` line of the private key file `text`, an Ed25519
/// key's -- a key of any other type signs in nowhere atomos configures, and
/// is refused: the public blob is in the file in the clear, the comment
/// where the key is not enciphered.
///
/// # Errors
///
/// [`Error`]: why the file is no OpenSSH file of one Ed25519 key.
pub fn public_of(text: &str) -> Result<String, Error> {
    let file = body(text)?;
    let mut reader = Reader::new(file.expose_secret());
    let (cipher, blob) = head(&mut reader)?;
    let encoded = crate::base64::encode(blob);
    // The comment is in the private section, which is readable only where
    // the key is not enciphered.
    let comment = if cipher == NONE {
        let mut section = Reader::new(reader.string()?);
        section.uint32()?;
        section.uint32()?;
        section.string()?;
        // After the type, Ed25519's two fields -- the public point and the
        // private key -- then the comment.
        section.string()?;
        section.string()?;
        String::from_utf8_lossy(section.string()?).into_owned()
    } else {
        String::new()
    };
    Ok(if comment.is_empty() {
        format!("{ED25519_TEXT} {encoded}")
    } else {
        format!("{ED25519_TEXT} {encoded} {comment}")
    })
}

/// The Ed25519 key an OpenSSH private key file holds, read whole.
pub struct Ed25519 {
    /// Its seed, RFC 8032's private key: secret memory.
    pub seed: SecretBox<[u8; SEED]>,
    /// Its public point, which its seed makes.
    pub public: [u8; POINT],
}

impl std::fmt::Debug for Ed25519 {
    /// Its public point alone: a private half is never said.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Ed25519")
            .field("public", &public_line(&self.public, ""))
            .finish_non_exhaustive()
    }
}

/// The Ed25519 key of the unenciphered private key file `text`: its seed
/// and its public point, held to agree -- the point after the type, the
/// second half of the private key and the point the seed makes (RFC 8032,
/// by OpenSSL) are one -- and the private section's check numbers to be
/// one, so that a file whose header names one key and whose private section
/// holds another is refused, never served as the key it names.
///
/// # Errors
///
/// [`Error`]: why the file is no OpenSSH file of one unenciphered Ed25519
/// key whose fields agree.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
pub fn ed25519_of(text: &str) -> Result<Ed25519, Error> {
    let file = body(text)?;
    let mut reader = Reader::new(file.expose_secret());
    let (cipher, blob) = head(&mut reader)?;
    if cipher != NONE {
        return Err(Error::Enciphered);
    }
    let mut section = Reader::new(reader.string()?);
    if section.uint32()? != section.uint32()? {
        return Err(Error::Unchecked);
    }
    if section.string()? != wire::ED25519 {
        return Err(Error::NotEd25519);
    }
    let point = section.string()?;
    let whole = section.string()?;
    // The comment OpenSSH writes after the key: a file that ends before it
    // is no file of OpenSSH's, as [`public_of`] reads it.
    section.string()?;
    let (Ok(public), Some((seed, second))) = (
        <[u8; POINT]>::try_from(point),
        whole.split_first_chunk::<SEED>(),
    ) else {
        return Err(Error::Disagreeing);
    };
    let made = crate::key::PrivateKey::ed25519_from_seed(seed)
        .and_then(|key| key.public())
        .and_then(|public| public.raw())
        .ok();
    // The header's blob is the key's, and nothing beside it: the public
    // line [`public_of`] reads off it is the key's own.
    if blob != wire::ed25519_blob(&public) || second != point || made.as_deref() != Some(point) {
        return Err(Error::Disagreeing);
    }
    Ok(Ed25519 {
        seed: SecretBox::init_with_mut(|kept| kept.copy_from_slice(seed)),
        public,
    })
}

#[cfg(test)]
mod tests {
    use super::wire::{Bounded, Writer};
    use super::{Error, ed25519_of, public_line, public_of, written};
    use crate::key::{Kind, PrivateKey, SEED};

    #[test]
    fn a_public_line_carries_its_comment_only_where_there_is_one() {
        let encoded = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(public_line(&[0; 32], ""), format!("ssh-ed25519 {encoded}"));
        assert_eq!(
            public_line(&[0; 32], "nick@gw01"),
            format!("ssh-ed25519 {encoded} nick@gw01")
        );
    }

    /// A new Ed25519 key's seed and its public point, as OpenSSL makes them.
    #[expect(
        clippy::disallowed_types,
        reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
    )]
    fn made() -> ([u8; SEED], [u8; 32]) {
        let key = PrivateKey::generated(Kind::Ed25519).expect("a key");
        let seed = key.ed25519_seed().expect("its seed");
        let public = key
            .public()
            .and_then(|public| public.raw())
            .expect("its point");
        (*seed.expose_secret(), public.try_into().expect("32 bytes"))
    }

    /// Verifies: REQ-SEC-15. Technique: round trip over keys made at random.
    /// Oracle: the key OpenSSL made, and the public line the file's writer
    /// names.
    ///
    /// A key file written is read back as its key -- seed and point -- and
    /// its public line, comment and all; what is said of it for debugging
    /// is its public line alone.
    #[test]
    fn a_key_file_written_is_read_back_as_its_key() {
        for comment in ["", "root@gw01"] {
            let (seed, public) = made();
            let text = written(&seed, &public, comment, [1, 2, 3, 4]).expect("written");
            let read = ed25519_of(text.expose_secret()).expect("read");
            assert_eq!(read.seed.expose_secret(), &seed);
            assert_eq!(read.public, public);
            assert_eq!(
                public_of(text.expose_secret()),
                Ok(public_line(&public, comment))
            );
            let shown = format!("{read:?}");
            assert_eq!(
                shown,
                format!("Ed25519 {{ public: {:?}, .. }}", public_line(&public, ""))
            );
        }
    }

    /// `bytes` as a field of a test's key file.
    fn field(bytes: &[u8]) -> Bounded<'_> {
        Bounded::new("field", bytes).expect("short")
    }

    /// The armoured key file of `body`.
    fn armoured(body: &[u8]) -> String {
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            crate::base64::encode(body)
        )
    }

    /// An OpenSSH private key file of `count` keys of `kind`, enciphered by
    /// `cipher`, whose private section holds `fields` fields and `comment`;
    /// and the public line it has.
    fn file(
        cipher: &str,
        count: u32,
        (kind, fields): (&str, usize),
        comment: &str,
    ) -> (String, String) {
        let mut blob = Vec::new();
        Writer::new(&mut blob)
            .string(field(kind.as_bytes()))
            .string(b"the public material");
        let mut section = vec![7; 8];
        let mut writer = Writer::new(&mut section);
        writer.string(field(kind.as_bytes()));
        for _ in 0..fields {
            writer.string(b"a field");
        }
        writer.string(field(comment.as_bytes()));
        let mut body = Vec::new();
        Writer::new(&mut body)
            .bytes(b"openssh-key-v1\0")
            .string(field(cipher.as_bytes()))
            .string(field(if cipher == "none" { b"none" } else { b"bcrypt" }))
            .string(b"")
            .uint32(count)
            .string(field(&blob))
            .string(field(&section));
        (
            armoured(&body),
            format!("{kind} {}", crate::base64::encode(&blob)),
        )
    }

    /// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
    ///
    /// Over the key types OpenSSH writes a private key file of: Ed25519's
    /// public line read off it, its comment where it is not enciphered;
    /// every other type refused, whatever its file holds after it.
    #[test]
    fn a_kept_key_signs_in_only_where_it_is_ed25519() {
        let (text, line) = file("none", 1, ("ssh-ed25519", 2), "nick@gw01");
        assert_eq!(public_of(&text), Ok(format!("{line} nick@gw01")));
        // No comment where it has none, or where it is enciphered.
        for (cipher, comment) in [("none", ""), ("aes256-ctr", "nick@gw01")] {
            let (text, line) = file(cipher, 1, ("ssh-ed25519", 2), comment);
            assert_eq!(public_of(&text), Ok(line), "{cipher}");
        }
        for typed in [
            ("ssh-rsa", 6),
            ("ecdsa-sha2-nistp256", 3),
            ("ecdsa-sha2-nistp384", 3),
            ("ecdsa-sha2-nistp521", 3),
            ("sk-ecdsa-sha2-nistp256@openssh.com", 4),
            ("sk-ssh-ed25519@openssh.com", 4),
            ("ssh-dss", 4),
        ] {
            for cipher in ["none", "aes256-ctr"] {
                let (text, _) = file(cipher, 1, typed, "nick@gw01");
                assert_eq!(
                    public_of(&text),
                    Err(Error::NotEd25519),
                    "{cipher} {typed:?}"
                );
                assert_eq!(
                    ed25519_of(&text).err(),
                    Some(Error::NotEd25519),
                    "{cipher} {typed:?}"
                );
            }
        }
        assert!(
            Error::NotEd25519
                .to_string()
                .starts_with("it holds no Ed25519 key")
                && Error::NotEd25519.to_string().contains("D-20261224-0120-6")
        );
        let (two, _) = file("none", 2, ("ssh-ed25519", 2), "");
        assert_eq!(
            public_of(&two).map_err(|error| error.to_string()),
            Err("it holds other than one key".to_owned())
        );
    }

    /// Verifies: a file framed as OpenSSH's private key that is not its
    /// format -- base64 that is not, another magic, a field that runs past
    /// its end -- is refused saying which. Technique: partition (one body of
    /// each refusal). Oracle: specification (`PROTOCOL.key` in OpenSSH's
    /// documentation: the magic, then each field in SSH's wire encoding).
    #[test]
    fn a_key_file_that_is_not_openssh_s_format_is_refused_saying_why() {
        let framed = |body: &str| {
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"
            )
        };
        for (text, said) in [
            ("no key".to_owned(), "not an OpenSSH private key file"),
            (framed("!!!!"), "its body is not base64"),
            (armoured(b"openssh-key-v2\0"), "not OpenSSH's key format"),
            (
                armoured(b"openssh-key-v1\0\0\0\0\x09none"),
                "a field runs past its end",
            ),
        ] {
            assert_eq!(
                public_of(&text).map_err(|error| error.to_string()),
                Err(said.to_owned()),
                "{text}"
            );
            assert_eq!(
                ed25519_of(&text).map_err(|error| error.to_string()).err(),
                Some(said.to_owned()),
                "{text}"
            );
        }
    }

    /// A key file of the Ed25519 key whose header names `named`, whose
    /// private section's check numbers are `checks`, and whose private
    /// section holds `point` and `whole` -- the cipher `cipher`.
    fn holding(
        cipher: &str,
        named: &[u8],
        checks: (u32, u32),
        point: &[u8],
        whole: &[u8],
    ) -> String {
        holding_ending(
            cipher,
            named,
            checks,
            (b"ssh-ed25519", point, whole),
            Some(b""),
        )
    }

    /// [`holding`]'s file, whose private section holds a key of `kind` and
    /// ends after `comment`, or after the key where there is none.
    fn holding_ending(
        cipher: &str,
        named: &[u8],
        checks: (u32, u32),
        (kind, point, whole): (&[u8], &[u8], &[u8]),
        comment: Option<&[u8]>,
    ) -> String {
        let mut blob = Vec::new();
        Writer::new(&mut blob)
            .string(b"ssh-ed25519")
            .string(field(named));
        let mut section = Vec::new();
        Writer::new(&mut section)
            .uint32(checks.0)
            .uint32(checks.1)
            .string(field(kind))
            .string(field(point))
            .string(field(whole));
        if let Some(comment) = comment {
            Writer::new(&mut section).string(field(comment));
        }
        let mut body = Vec::new();
        Writer::new(&mut body)
            .bytes(b"openssh-key-v1\0")
            .string(field(cipher.as_bytes()))
            .string(b"none")
            .string(b"")
            .uint32(1)
            .string(field(&blob))
            .string(field(&section));
        armoured(&body)
    }

    /// Verifies: the SSH host key agent serves the key a file says, or none
    /// (the coordinator's ruling on speed-r15 D-1 (a), 2026-12-31).
    /// Technique: partition over the ways the fields of a key file can
    /// disagree. Oracle: RFC 8032 (a seed makes one point) and
    /// `PROTOCOL.key` (the private key is the seed and the point; the two
    /// check numbers are one).
    ///
    /// A file whose header names one key and whose private section holds
    /// another or a key of another type, whose header holds more than its
    /// key, whose seed makes
    /// another point than the one beside it, whose fields are of other
    /// lengths, whose check numbers differ, whose private section ends
    /// before the comment or whose key is enciphered is refused; the one
    /// whose fields agree is read -- as a whole, and as [`public_of`] reads
    /// its public line.
    #[test]
    fn a_key_file_whose_fields_disagree_is_refused() {
        let (seed, public) = made();
        let (_, other) = made();
        let whole = |seed: &[u8; SEED], point: &[u8; 32]| [&seed[..], &point[..]].concat();
        let agreeing = holding("none", &public, (7, 7), &public, &whole(&seed, &public));
        assert_eq!(
            ed25519_of(&agreeing).map(|key| key.public).ok(),
            Some(public)
        );
        assert_eq!(
            public_of(&agreeing),
            Ok(public_line(&public, "")),
            "the line of a key read whole"
        );
        let longer = [&public[..], &[0]].concat();
        let ending = |comment| {
            holding_ending(
                "none",
                &public,
                (7, 7),
                (b"ssh-ed25519", &public, &whole(&seed, &public)),
                comment,
            )
        };
        assert_eq!(
            ed25519_of(&ending(Some(b"root@gw01")))
                .map(|key| key.public)
                .ok(),
            Some(public)
        );
        for (text, refused) in [
            (
                holding("none", &longer, (7, 7), &public, &whole(&seed, &public)),
                Error::Disagreeing,
            ),
            (ending(None), Error::Malformed(super::wire::Error::Short)),
            (
                holding_ending(
                    "none",
                    &public,
                    (7, 7),
                    (b"ssh-rsa", &public, &whole(&seed, &public)),
                    Some(b""),
                ),
                Error::NotEd25519,
            ),
            (
                holding("none", &other, (7, 7), &public, &whole(&seed, &public)),
                Error::Disagreeing,
            ),
            (
                holding("none", &public, (7, 7), &other, &whole(&seed, &public)),
                Error::Disagreeing,
            ),
            (
                holding("none", &other, (7, 7), &other, &whole(&seed, &other)),
                Error::Disagreeing,
            ),
            (
                holding("none", &public, (7, 7), &public, &seed),
                Error::Disagreeing,
            ),
            (
                holding(
                    "none",
                    &public,
                    (7, 7),
                    &public[..31],
                    &whole(&seed, &public),
                ),
                Error::Disagreeing,
            ),
            (
                holding("none", &public, (7, 8), &public, &whole(&seed, &public)),
                Error::Unchecked,
            ),
            (
                holding(
                    "aes256-ctr",
                    &public,
                    (7, 7),
                    &public,
                    &whole(&seed, &public),
                ),
                Error::Enciphered,
            ),
        ] {
            assert_eq!(ed25519_of(&text).err(), Some(refused), "{refused}");
        }
    }
}
