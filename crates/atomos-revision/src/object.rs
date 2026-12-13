// SPDX-License-Identifier: Apache-2.0

//! Git's objects as Git names and stores them: the four kinds, the name of
//! one -- the SHA-1 of its kind, its length and its bytes -- and the
//! envelope a loose object is kept in once it is inflated (`gitformat-
//! objects(5)`'s "loose object" form: `<kind> <length>\0<bytes>`).

/// The length of an object's name, SHA-1's: a repository in SHA-256's
/// object format is one this reads no object of.
pub const NAME: usize = 20;

/// An object's name: the SHA-1 of what [`id`] hashes.
pub type Name = [u8; NAME];

/// What is wrong with a loose object's envelope.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No kind, or one Git does not have.
    #[error("the object names no kind Git has")]
    Kind,
    /// No length, or one that is not the length of what follows.
    #[error("the object's length is not the length of its bytes")]
    Length,
}

/// The kinds of object Git has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A commit: a tree, its parents, who made it and when.
    Commit,
    /// A tree: a directory's names, each with its mode and its object.
    Tree,
    /// A blob: a file's bytes.
    Blob,
    /// An annotated tag.
    Tag,
}

impl Kind {
    /// The word an object's envelope writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Commit => "commit",
            Self::Tree => "tree",
            Self::Blob => "blob",
            Self::Tag => "tag",
        }
    }

    /// The kind a pack's entry header numbers so (`gitformat-pack(5)`):
    /// none for a number that is no kind -- a delta's, or none at all.
    #[must_use]
    pub fn numbered(number: u8) -> Option<Self> {
        match number {
            1 => Some(Self::Commit),
            2 => Some(Self::Tree),
            3 => Some(Self::Blob),
            4 => Some(Self::Tag),
            _ => None,
        }
    }
}

/// The name Git gives an object of `kind` holding `bytes`: the SHA-1 of
/// its envelope, through OpenSSL (§4).
#[must_use]
pub fn id(kind: Kind, bytes: &[u8]) -> Name {
    let mut hash = openssl::sha::Sha1::new();
    hash.update(kind.word().as_bytes());
    hash.update(format!(" {}\0", bytes.len()).as_bytes());
    hash.update(bytes);
    hash.finish()
}

/// A loose object, inflated: its kind and its bytes.
///
/// # Errors
///
/// [`Error`]: the envelope names no kind Git has, or a length its bytes
/// are not.
pub fn read(inflated: &[u8]) -> Result<(Kind, &[u8]), Error> {
    let space = inflated
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or(Error::Kind)?;
    let kind = [Kind::Commit, Kind::Tree, Kind::Blob, Kind::Tag]
        .into_iter()
        .find(|kind| kind.word().as_bytes() == &inflated[..space])
        .ok_or(Error::Kind)?;
    let after = &inflated[space + 1..];
    let end = after
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Length)?;
    let digits = &after[..end];
    // Git writes the length in decimal and nothing else: no sign, no
    // leading nought but the length nought itself.
    let canonical = !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits[0] != b'0');
    let length = std::str::from_utf8(digits)
        .ok()
        .filter(|_| canonical)
        .and_then(|digits| digits.parse::<usize>().ok())
        .ok_or(Error::Length)?;
    let bytes = &after[end + 1..];
    if bytes.len() != length {
        return Err(Error::Length);
    }
    Ok((kind, bytes))
}

#[cfg(test)]
mod tests {
    use super::{Error, Kind, id, read};

    #[test]
    fn an_object_is_named_as_git_names_it() {
        // `git hash-object -t blob /dev/null` and `git mktree </dev/null`.
        assert_eq!(
            hex::encode(id(Kind::Blob, b"")),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        assert_eq!(
            hex::encode(id(Kind::Tree, b"")),
            "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        );
        // `printf 'hello\n' | git hash-object --stdin`.
        assert_eq!(
            hex::encode(id(Kind::Blob, b"hello\n")),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
    }

    #[test]
    fn every_kind_is_read_by_its_word() {
        for kind in [Kind::Commit, Kind::Tree, Kind::Blob, Kind::Tag] {
            let envelope = format!("{} 3\0abc", kind.word());
            assert_eq!(read(envelope.as_bytes()), Ok((kind, &b"abc"[..])));
        }
        assert_eq!(read(b"blob 0\0"), Ok((Kind::Blob, &b""[..])));
    }

    #[test]
    fn a_pack_numbers_the_four_kinds_and_nothing_else() {
        assert_eq!(Kind::numbered(1), Some(Kind::Commit));
        assert_eq!(Kind::numbered(2), Some(Kind::Tree));
        assert_eq!(Kind::numbered(3), Some(Kind::Blob));
        assert_eq!(Kind::numbered(4), Some(Kind::Tag));
        for other in [0, 5, 6, 7] {
            assert_eq!(Kind::numbered(other), None);
        }
    }

    #[test]
    fn an_envelope_git_does_not_write_is_refused() {
        for (envelope, refused) in [
            (&b"blob"[..], Error::Kind),
            (b"tome 3\0abc", Error::Kind),
            (b"blob 3abc", Error::Length),
            (b"blob \0", Error::Length),
            (b"blob +3\0abc", Error::Length),
            (b"blob 03\0abc", Error::Length),
            (b"blob 4\0abc", Error::Length),
            (b"blob 2\0abc", Error::Length),
            (b"blob 99999999999999999999999\0abc", Error::Length),
        ] {
            assert_eq!(read(envelope), Err(refused), "{envelope:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn a_loose_envelope_of_any_bytes_reads_back(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        ) {
            let mut written = b"blob ".to_vec();
            written.extend_from_slice(bytes.len().to_string().as_bytes());
            written.push(0);
            written.extend_from_slice(&bytes);
            proptest::prop_assert_eq!(read(&written), Ok((Kind::Blob, &bytes[..])));
        }
    }
}
