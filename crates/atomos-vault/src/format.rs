// SPDX-License-Identifier: Apache-2.0

//! The file: what is on each line, and what a broken one says.
//!
//! Text, one entry per line, entry names in the clear. The reasoning is
//! [decision 0012](../../../docs/decisions/0012-the-vault-format.md); what is
//! here is the reading and the writing of it, and the refusals.

use std::collections::BTreeMap;

use atomos_cryptography::base64::{decode_unpadded, encode_unpadded};
use atomos_cryptography::password::{self, Cost, SealedKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::{mac, random, seal};
use atomos_secret::{KEY, Key};

/// The first line of every vault, which is how one is recognised. What it is,
/// not which atomos wrote it: a vault carries no version (§13a).
pub(crate) const MAGIC: &str = "atomos vault";

/// What the first line of a device vault says (Q-128) -- and what
/// its master key is sealed against, as the build-time vault's is sealed
/// against its header.
pub(crate) const DEVICE_MAGIC: &str = "atomos device vault";

/// What the last line of a vault starts with: its tag, over every line
/// above it. A space, which an entry line never has before its tab, so the
/// tag can never be read as an entry -- whatever an entry is called.
pub(crate) const TAG: &str = "tag ";

/// What the last line of a vault of an atomos before started with: a seal
/// under the master key itself, AES-256-GCM-SIV over nothing. Such a vault
/// is refused as it is read, before any key is derived, and nothing
/// converts it (decision 0082; decision 0012 as amended 2027-01-01).
pub(crate) const FORMER_SEAL: &str = "sealed ";

/// What the key a vault's tag is made under is derived under, from the key
/// its entries are encrypted with (D-20270101-1108-6): so that the tag is
/// made under no key that encrypts, and no other use of that key gives its
/// key.
pub(crate) const TAG_LABEL: &[u8] = b"atomos vault tag";

/// The size of a wrapped master key: the seal's nonce, the key and the tag.
pub(crate) const WRAPPED: usize = seal::NONCE + KEY + seal::TAG;

/// What separates an entry's name from what it holds.
///
/// A tab, and a name may not contain one — so a line has exactly two parts
/// however strange the name somebody chose.
pub(crate) const SEPARATOR: char = '\t';

/// How long a name may be.
const LONGEST_NAME: usize = 64;

/// What can go wrong with a vault.
///
/// Every variant says what was expected and what was found, because the person
/// reading it is holding a file they cannot open and has no other way to find
/// out why (§6).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The passphrase does not open this vault.
    #[error(
        "this passphrase does not open the vault. Nothing here says whether the passphrase or \
         the file is wrong, because the vault cannot tell the difference either"
    )]
    Passphrase,

    /// The unlock key -- the TPM's, or the one a passphrase gave already --
    /// does not open this vault.
    #[error(
        "the unlock key does not open the vault: it was sealed or derived for another vault, or \
         the file was changed since, which the vault cannot tell apart"
    )]
    Unlock,

    /// The vault's master key a device keeps does not open with the
    /// device's own unlock key -- the one its TPM keeps, or the one its key
    /// wrap holds (D-20261224-0120).
    #[error(
        "the vault's master key this device keeps does not open with this device's own unlock \
         key: its installation was cut short, or its files are another installation's. Install \
         it again with atomos Setup, or recover its key from the escrow"
    )]
    DeviceMaster,

    /// The passphrase gives the image's unlock key, which opens the vault
    /// the image carries, and no key wrap the device keeps opens with it to
    /// a key its master wrap opens with (D-20261224-0120): the passphrase
    /// is right, and the device's files are not whole.
    #[error(
        "the passphrase is this image's, and no key wrap this device keeps opens with it to a key \
         its master wrap opens with: its installation was cut short, or its files were changed \
         or are another installation's. Install it again with atomos Setup, or recover its key \
         from the escrow"
    )]
    DeviceKey,

    /// The passphrase gives the image's unlock key, which opens the vault
    /// the image carries, and none of the key wraps the device keeps opens
    /// with it (D-20261224-0120). Two causes look alike, as a key wrap opens
    /// only with the key it was made under and a changed one opens with
    /// none: a vault made anew since the device was installed -- under
    /// another salt, so another image's key -- or key wraps that were
    /// changed. Each has its way back (decision 0258 as amended 2026-12-27).
    #[error(
        "the passphrase is this image's, and none of the key wraps this device keeps opens with \
         it: either the vault was made anew since the device was installed -- the version before \
         opens it, and a vault made anew reaches the device by installing it again \
         (D-20261224-0123) -- or the key wraps on its ESPs were changed -- install it again with \
         atomos Setup, or recover its key from the escrow"
    )]
    KeyWrapsUnopened,

    /// The vault an image carries is sealed under another master key than
    /// the one a device was installed with (D-20261224-0120).
    #[error(
        "the vault this version carries is sealed under another master key than the one this \
         device was installed with: its entries open with nothing it keeps. A vault made anew \
         reaches an installed device only by installing it again, until a new master key is \
         wrapped to each device (D-20261224-0123)"
    )]
    AnotherMaster,

    /// The file is not a vault, or is not all there.
    #[error("this is not a vault that can be read: {what}")]
    Damaged {
        /// What about it.
        what: String,
    },

    /// A vault sealed under a passphrase where a project's vault is read: the
    /// form a project's vault had before decision 0057, which is not read
    /// (decision 0082). Told apart from damage, for it is none.
    #[error(
        "this is a vault sealed under a passphrase, the form a project's vault had before \
         decision 0057, and a project's vault is not read in it -- no form of an atomos before \
         is (decision 0082): move it away, make the project's vault anew with `atomos vault \
         init`, and set its entries again"
    )]
    PassphraseForm,

    /// A key derivation nobody should accept.
    #[error(
        "the key derivation asks for m={}, t={}, p={}, and the floor is m={}, t={}, p={}. \
         Below it a stolen vault is a vault somebody opens, so this is refused rather than \
         warned about (decision 0001)",
        asked.memory(), asked.passes(), asked.lanes(),
        Cost::FLOOR.memory(), Cost::FLOOR.passes(), Cost::FLOOR.lanes()
    )]
    Weak {
        /// What the header asked for, or the caller.
        asked: Cost,
    },

    /// A key derivation no machine finishes.
    #[error(
        "the key derivation asks for m={}, t={}, p={}, and the most this project derives with \
         is m={}, t={}, p={}. The cost is read before anything in the vault can be checked, so \
         a damaged or rewritten header would otherwise hold the command for hours rather than \
         fail",
        asked.memory(), asked.passes(), asked.lanes(),
        Cost::CEILING.memory(), Cost::CEILING.passes(), Cost::CEILING.lanes()
    )]
    Excessive {
        /// What the header asked for, or the caller.
        asked: Cost,
    },

    /// A name a vault cannot hold.
    #[error(
        "{name:?} is not a usable entry name: {why}. A name is 1 to {LONGEST_NAME} characters \
         of a-z, 0-9, underscore and hyphen -- it is written in YAML as `vault:<name>` and it \
         is stored in the clear, so it is a name and not a sentence"
    )]
    Name {
        /// The name as it was given.
        name: String,
        /// What is wrong with it.
        why: &'static str,
    },

    /// The file is not what its tag was made over.
    #[error(
        "the vault does not match its own tag: a line in it was changed, added, taken away, or \
         put back from another version of the file. Nothing in it is used, because which line \
         is not what it says cannot be told. Restore the vault from a copy that opens, or set \
         the entries again in a new one (Q-100)"
    )]
    Altered,

    /// A vault that ends with a seal, as an atomos before ended one,
    /// where a vault ends with its tag (D-20270101-1108-6): not read
    /// (decision 0082). Told apart from damage, for it is none.
    #[error(
        "this vault ends with a seal, as an atomos before ended one, where a vault ends with its \
         tag, and no vault of an atomos before is read (decision 0082): read its entries with \
         the atomos that wrote it, make the vault anew with this one, and set them again"
    )]
    Untagged,

    /// A device vault the key it was given does not open: another unlock
    /// key made it -- another device's, or another vault's (Q-128).
    #[error(
        "this device vault does not open with this machine's unlock key: its key comes from \
         that key, and another one made it -- another device's, or another vault's. Nothing in it \
         is used"
    )]
    Foreign,

    /// A project's vault that is not encrypted to the key it was opened
    /// with (decision 0057).
    #[error(
        "this vault is not encrypted to the key {fingerprint}: an administrator admits its \
         holder with `atomos admin add`, which encrypts the vault to it"
    )]
    Recipient {
        /// The key's fingerprint.
        fingerprint: String,
    },

    /// A device key's escrow that is not wrapped to the key it was opened
    /// with (D-20261224-0120).
    #[error(
        "the escrow of the device key {device} is not wrapped to the key {fingerprint}: it opens \
         with the key of a recipient it names, the project's recovery key (Q-486)"
    )]
    Escrowed {
        /// The fingerprint of the key it was opened with.
        fingerprint: String,
        /// The fingerprint of the device's key it keeps.
        device: String,
    },

    /// No such entry.
    #[error("the vault holds no entry called {name:?}")]
    Missing {
        /// The name that was asked for.
        name: String,
    },

    /// A step of an entry's generations the model refuses (roadmap
    /// M5.37): a phase taken out of its order, or before the one before
    /// it was delivered.
    #[error("the entry {name:?}: {refusal}")]
    Rotation {
        /// The entry.
        name: String,
        /// Why: boxed, so that every error of the vault's stays the size
        /// its other variants give it.
        refusal: Box<crate::generation::Refusal>,
    },

    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },
}

/// A vault as it was read, before anything is opened: its master key as
/// it is kept -- `K`, a [`SealedKey`] after the build-time vault's header,
/// or a device vault's sealed bytes -- its entries and its tag.
///
/// No `Debug`: it holds the wrapped key and every ciphertext, which the vault's
/// own `Debug` keeps out of logs for a reason.
pub(crate) struct File<K> {
    /// The master key, still wrapped.
    pub(crate) key: K,
    /// The entries, still sealed, by name.
    pub(crate) entries: BTreeMap<String, Vec<u8>>,
    /// The tag over the whole file.
    pub(crate) tag: Tag,
}

/// A vault's tag, and the text it was made over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tag {
    /// The tag, as long as HMAC-SHA-256's.
    pub(crate) tag: [u8; mac::LENGTH],
    /// Every line above it, as written.
    pub(crate) over: Vec<u8>,
}

/// The tag `written`, its last line after [`TAG`], over the text `over`:
/// refused, said, where it is no base64 of a tag's length.
pub(crate) fn tag_read(written: &str, over: &str) -> Result<Tag, Error> {
    let damaged = |what: String| Error::Damaged { what };
    let bytes =
        decode_unpadded(written).map_err(|_| damaged("the tag is not base64".to_owned()))?;
    let tag = <[u8; mac::LENGTH]>::try_from(bytes.as_slice()).map_err(|_| {
        damaged(format!(
            "the tag is {} bytes long, where a tag is {}",
            bytes.len(),
            mac::LENGTH
        ))
    })?;
    Ok(Tag {
        tag,
        over: over.as_bytes().to_vec(),
    })
}

/// The key a vault's tag is made under: the policy's HMAC-SHA-256 under
/// the key HKDF-SHA-256 derives from the key the vault's entries are
/// encrypted with, under [`TAG_LABEL`] (`mac::Key::derived`) -- never that
/// key itself (D-20270101-1108-6).
pub(crate) struct TagKey(mac::Key);

impl TagKey {
    /// The tag key of the vault whose entries are encrypted under `key`, of
    /// `kind`: the register's row of a machine's vault's, a runtime vault's
    /// or the project vault's.
    pub(crate) fn of(kind: KeyKind, key: &Key) -> Result<Self, Error> {
        Ok(Self(mac::Key::derived(kind, key, TAG_LABEL)?))
    }

    /// `lines` ended with their tag under this key.
    pub(crate) fn tagged(&self, lines: String) -> Result<String, Error> {
        let tag: [u8; mac::LENGTH] = self.0.sign(lines.as_bytes())?;
        Ok(with_tag(lines, &tag))
    }

    /// Whether `tag` is the tag of the lines it was read under, under this
    /// key: compared in constant time.
    pub(crate) fn holds(&self, tag: &Tag) -> Result<bool, Error> {
        Ok(self.0.verify::<{ mac::LENGTH }>(&tag.over, &tag.tag)?)
    }
}

impl From<password::Error> for Error {
    /// A cost below the floor or above the ceiling as the vault says it; a
    /// salt too short as a damaged header; a derivation OpenSSL refused, or
    /// an OpenSSL without the thread pool its lanes run on, as the
    /// derivation said it.
    fn from(error: password::Error) -> Self {
        match error {
            password::Error::Unsalted { .. } => Self::Damaged {
                what: "the salt is shorter than a salt".to_owned(),
            },
            password::Error::Weak { asked } => Self::Weak { asked },
            password::Error::Excessive { asked } => Self::Excessive { asked },
            password::Error::Underived { .. } | password::Error::Unthreaded => Self::Unusable {
                what: error.to_string(),
            },
        }
    }
}

impl From<password::Unread> for Error {
    /// A header or a sealed master key that could not be read: the vault
    /// is damaged, as the record said.
    fn from(error: password::Unread) -> Self {
        Self::Damaged { what: error.what }
    }
}

impl From<random::Unmade> for Error {
    /// A key not made: of a kind of another algorithm, or for want of
    /// randomness, said as the cryptography said it.
    fn from(error: random::Unmade) -> Self {
        Self::Unusable {
            what: error.to_string(),
        }
    }
}

impl From<random::Unavailable> for Error {
    /// The machine produced no randomness: said as it said it.
    fn from(error: random::Unavailable) -> Self {
        Self::Unusable {
            what: error.to_string(),
        }
    }
}

impl From<seal::Error> for Error {
    /// Nothing was sealed: said as the seal said it.
    fn from(error: seal::Error) -> Self {
        Self::Unusable {
            what: error.to_string(),
        }
    }
}

impl From<mac::Refused> for Error {
    /// No tag was made or checked: said as the MAC said it.
    fn from(error: mac::Refused) -> Self {
        Self::Unusable {
            what: atomos_error::said(&error),
        }
    }
}

/// A build-time vault's file read into its parts: its first line, then its
/// master key sealed after its header -- the one passphrase-sealed key
/// record, [`SealedKey`], read by its one reader --, then its entries and
/// its tag. Its header is read for its shape here, so that a file that
/// cannot work says so before anybody is asked for a passphrase.
pub(crate) fn read(written: &str) -> Result<File<SealedKey>, Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };
    let mut lines = lines(written);
    let mut next = || lines.next().map(|(_, line)| line);
    if next() != Some(MAGIC) {
        return Err(damaged("the first line is not \"atomos vault\""));
    }
    let header = next().ok_or_else(|| damaged("there is no header line"))?;
    let sealed = next().ok_or_else(|| damaged("there is no master key line"))?;
    let key = SealedKey::read_lines(header, sealed)?;
    let (entries, tag) = entries(written, lines)?;
    Ok(File { key, entries, tag })
}

/// A device vault's file read into its parts: its first line, then its
/// master key sealed against that line, then its entries and its tag.
pub(crate) fn read_device(written: &str) -> Result<File<Vec<u8>>, Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };
    let mut lines = lines(written);
    let mut next = || lines.next().map(|(_, line)| line);
    if next() != Some(DEVICE_MAGIC) {
        return Err(damaged("the first line is not \"atomos device vault\""));
    }
    let wrapped = next().ok_or_else(|| damaged("there is no master key line"))?;
    let wrapped =
        decode_unpadded(wrapped).map_err(|_| damaged("the master key line is not base64"))?;
    // Told as the file is read, before any key is tried: a vault sealed
    // otherwise -- by an atomos before, which is not read (decision 0082)
    // -- is never taken for a wrong key.
    if wrapped.len() != WRAPPED {
        return Err(Error::Damaged {
            what: format!(
                "the key is sealed in {} bytes, where one is sealed in {WRAPPED}",
                wrapped.len()
            ),
        });
    }
    let (entries, tag) = entries(written, lines)?;
    Ok(File {
        key: wrapped,
        entries,
        tag,
    })
}

/// Each line of `written` with where it starts, so that the tag can be
/// checked over exactly the text above it.
fn lines(written: &str) -> impl Iterator<Item = (usize, &str)> {
    written
        .split_inclusive('\n')
        .scan(0, |at: &mut usize, raw: &str| {
            let start = *at;
            *at += raw.len();
            Some((start, raw.strip_suffix('\n').unwrap_or(raw)))
        })
}

/// The entries and the tag of the lines left of `written`.
fn entries<'a>(
    written: &str,
    lines: impl Iterator<Item = (usize, &'a str)>,
) -> Result<(BTreeMap<String, Vec<u8>>, Tag), Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };
    let mut entries = BTreeMap::new();
    let mut tag = None;
    for (number, (start, line)) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        if tag.is_some() {
            return Err(damaged(
                "there is something after the tag, which is the last line",
            ));
        }
        if line.starts_with(FORMER_SEAL) {
            return Err(former_seal(&written[start..]));
        }
        if let Some(written_tag) = line.strip_prefix(TAG) {
            tag = Some(tag_read(written_tag, &written[..start])?);
            continue;
        }
        let (name, sealed_entry) = line.split_once(SEPARATOR).ok_or_else(|| Error::Damaged {
            what: format!("entry {} has no tab in it", number + 1),
        })?;
        usable_name(name)?;
        let sealed_entry = decode_unpadded(sealed_entry).map_err(|_| Error::Damaged {
            what: format!("the entry {name:?} is not base64"),
        })?;
        // Twice is damage, not an update: a merge that kept both lines would
        // otherwise open with whichever came last, and say nothing.
        if entries.insert(name.to_owned(), sealed_entry).is_some() {
            return Err(Error::Damaged {
                what: format!("the entry {name:?} is in it twice"),
            });
        }
    }
    let tag = tag.ok_or_else(|| {
        damaged(
            "a vault ends with its tag, and this one does not: it was cut short, or the tag was \
             taken away",
        )
    })?;
    Ok((entries, tag))
}

/// What a line that begins as a seal of an atomos before says, `rest` the
/// text from it on: a vault of an atomos before where it is the last line,
/// as that seal was ([`Error::Untagged`]), and damage anywhere else.
pub(crate) fn former_seal(rest: &str) -> Error {
    if rest.lines().skip(1).all(str::is_empty) {
        Error::Untagged
    } else {
        Error::Damaged {
            what: "a line begins as the seal an atomos before ended a vault with, and is not \
                   the last"
                .to_owned(),
        }
    }
}

/// A build-time vault's lines above its entries: its first line, and its
/// master key sealed after its header.
pub(crate) fn head(key: &SealedKey) -> String {
    format!("{MAGIC}\n{}", key.written())
}

/// A device vault's lines above its entries: its first line, and its
/// master key sealed against it.
pub(crate) fn device_head(wrapped: &[u8]) -> String {
    format!("{DEVICE_MAGIC}\n{}\n", encode_unpadded(wrapped))
}

/// A vault's lines as they are written down, all but the tag: `head`,
/// then its entries. What the tag is made over, and what [`with_tag`]
/// ends.
pub(crate) fn write(head: String, entries: &BTreeMap<String, Vec<u8>>) -> String {
    let mut out = head;
    out.reserve(entries.len() * 96 + 64);
    // In name order, because a map's order is not a decision anybody made and
    // the same content has to be the same bytes (§13).
    for (name, sealed) in entries {
        out.push_str(name);
        out.push(SEPARATOR);
        out.push_str(&encode_unpadded(sealed));
        out.push('\n');
    }
    out
}

/// A vault's lines, ended with `tag`, the tag made over them.
pub(crate) fn with_tag(mut lines: String, tag: &[u8]) -> String {
    lines.push_str(TAG);
    lines.push_str(&encode_unpadded(tag));
    lines.push('\n');
    lines
}

/// Whether a name is one a vault can hold.
///
/// # Errors
///
/// [`Error::Name`], saying which rule it broke.
pub(crate) fn usable_name(name: &str) -> Result<(), Error> {
    let refuse = |why| {
        Err(Error::Name {
            name: name.to_owned(),
            why,
        })
    };

    if name.is_empty() {
        return refuse("it is empty");
    }
    if name.len() > LONGEST_NAME {
        return refuse("it is longer than a name");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return refuse(
            "it has something in it that is not a lowercase letter, a digit, an underscore or a hyphen",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::password::{self, Cost, Header, SealedKey};
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::{random, seal};
    use atomos_secret::{KEY, SecretBox};

    use super::{Error, MAGIC, WRAPPED, head, read, usable_name, with_tag, write};

    /// A tag of the length a tag is, where a case is about what is around
    /// it.
    const A_TAG: [u8; atomos_cryptography::mac::LENGTH] = [3; atomos_cryptography::mac::LENGTH];

    #[test]
    fn what_the_cryptography_refused_is_said_in_the_vault_s_words() {
        let weak = Error::from(password::Error::Weak { asked: Cost::FLOOR });
        assert!(
            matches!(weak, Error::Weak { asked } if asked == Cost::FLOOR),
            "{weak:?}"
        );
        let excessive = Error::from(password::Error::Excessive {
            asked: Cost::CEILING,
        });
        assert!(
            matches!(excessive, Error::Excessive { asked } if asked == Cost::CEILING),
            "{excessive:?}"
        );
        let unsalted = Error::from(password::Error::Unsalted { length: 8 });
        assert!(
            matches!(&unsalted, Error::Damaged { what } if what == "the salt is shorter than a salt"),
            "{unsalted:?}"
        );
        let unread = Error::from(password::Unread {
            what: "the header does not say argon2id".to_owned(),
        });
        assert!(
            matches!(&unread, Error::Damaged { what } if what == "the header does not say argon2id"),
            "{unread:?}"
        );
        let why = || atomos_cryptography::key::PublicKey::read_pem(b"no key").expect_err("refused");
        for (error, said) in [
            (
                Error::from(password::Error::Underived { why: why() }),
                "the key could not be derived: ",
            ),
            (
                Error::from(password::Error::Unthreaded),
                "the key could not be derived: the OpenSSL linked has no thread pool",
            ),
            (
                Error::from(random::Unavailable { why: why() }),
                "this machine would not produce randomness: ",
            ),
            (
                Error::from(seal::Error::Unsealed),
                "the secret could not be sealed",
            ),
        ] {
            assert!(
                matches!(&error, Error::Unusable { what } if what.starts_with(said)),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    /// A master key sealed after a header at the floor, under a key of
    /// sevens.
    fn a_key() -> SealedKey {
        let header = Header::salted(Cost::FLOOR, &[7u8; 16]).expect("a salt");
        let key = |byte: u8| SecretBox::new(Box::new([byte; KEY]));
        SealedKey::seal(header, &key(7), &key(9)).expect("sealed")
    }

    #[test]
    fn a_file_is_its_header_its_key_and_a_line_for_each_entry() {
        let mut entries = BTreeMap::new();
        entries.insert("second".to_owned(), vec![2u8; 8]);
        entries.insert("first".to_owned(), vec![1u8; 8]);

        let key = a_key();
        let lines = write(head(&key), &entries);
        let written = with_tag(lines.clone(), &A_TAG);
        let read_lines: Vec<&str> = written.lines().collect();
        assert_eq!(read_lines[0], MAGIC);
        assert_eq!(read_lines[1], key.header().to_string());
        assert_eq!(
            format!("{}\n{}\n", read_lines[1], read_lines[2]),
            key.written()
        );
        assert_eq!(read_lines.len(), 6);
        // In name order, whatever order they were added in: the entries are a
        // map ordered by name, so the same entries are the same bytes.
        assert!(
            read_lines[3].starts_with("first\t"),
            "in name order: {written}"
        );
        assert!(read_lines[4].starts_with("second\t"), "{written}");
        // And the tag last, over every line above it.
        assert!(read_lines[5].starts_with("tag "), "{written}");

        let back = read(&written).expect("read back");
        assert_eq!(back.entries.len(), 2);
        assert_eq!(back.entries["first"], vec![1u8; 8]);
        assert_eq!(back.key, key);
        assert_eq!(back.tag.tag, A_TAG);
        assert_eq!(back.tag.over, lines.as_bytes());

        // An empty line -- the one an editor leaves at the end -- is read
        // past, and the file is the same (metamorphic: the file with one
        // more line's end after its tag reads as it did; the oracle is the
        // file read without it).
        let ended = read(&format!("{written}\n")).expect("read past its empty line");
        assert_eq!(ended.entries, back.entries);
        assert_eq!(ended.key, back.key);
        assert_eq!(ended.tag.tag, back.tag.tag);
        assert_eq!(ended.tag.over, back.tag.over);

        // Without its tag it is no vault: nothing is read that a tag does
        // not cover.
        let Err(untagged) = read(&lines) else {
            panic!("a vault with no tag");
        };
        assert!(
            untagged.to_string().contains("ends with its tag"),
            "{}",
            atomos_error::said(&untagged)
        );
    }

    #[test]
    fn a_file_that_is_not_a_vault_says_so_before_anybody_is_asked_for_a_passphrase() {
        // The master key as this atomos seals one, where a case is about a
        // line after it.
        let sealed = atomos_cryptography::base64::encode_unpadded(&[0u8; WRAPPED]);
        let header = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA";
        let head = format!("atomos vault\n{header}");
        let tag = format!(
            "tag {}",
            atomos_cryptography::base64::encode_unpadded(&A_TAG)
        );
        for (broken, expected) in [
            ("something else entirely\n".to_owned(), "first line"),
            ("atomos vault 2\n".to_owned(), "first line"),
            ("atomos vault 1\n".to_owned(), "first line"),
            ("atomos vault\n".to_owned(), "no header line"),
            (format!("{head}\n"), "no master key"),
            (
                format!("atomos vault\n$argon2i$v=19$m=65536,t=3,p=4$AAAA\n{sealed}\n"),
                "does not say argon2id",
            ),
            (format!("{head}\nnot base64!\n"), "sealed key is not base64"),
            (format!("{head}\n{sealed}\nno tab here\n"), "has no tab"),
            (
                format!("{head}\n{sealed}\nname\tnot base64!\n"),
                "not base64",
            ),
            (
                format!("{head}\n{sealed}\nname\tAAAA\n"),
                "ends with its tag, and this one does not",
            ),
            (
                format!("{head}\n{sealed}\n{tag}\nname\tAAAA\n"),
                "something after the tag",
            ),
            (format!("{head}\n{sealed}\ntag not!\n"), "tag is not base64"),
            (
                format!("{head}\n{sealed}\ntag AAAA\n"),
                "the tag is 3 bytes long, where a tag is 32",
            ),
            (
                format!("{head}\nAAAA\n{tag}\n"),
                "sealed in 3 bytes, where one is sealed in 60",
            ),
            (
                format!("{head}\n{sealed}\nname\tAAAA\nname\tAAAA\n{tag}\n"),
                "in it twice",
            ),
        ] {
            let Err(error) = read(&broken) else {
                panic!("{broken:?} is not a vault");
            };
            assert!(
                error.to_string().contains(expected),
                "for {broken:?}: {}",
                atomos_error::said(&error)
            );
        }
    }

    /// Verifies: REQ-VAULT-369; D-20270101-1108-6 (a vault's last line is
    /// its tag, by the one construction of atomos's keyed integrity).
    /// Technique: partition. Oracle: an independent implementation of RFC
    /// 5869 and RFC 2104 -- Python's `hmac` and `hashlib`:
    /// `hmac.new(hkdf(bytes([5]*32), b"atomos vault tag"), lines, sha256)`,
    /// and the same under the key's own bytes.
    ///
    /// The tag is HMAC-SHA-256 under the key HKDF derives from the vault's
    /// key under `atomos vault tag` -- never under that key itself -- over
    /// every line above it, and holds for those lines alone.
    #[test]
    fn a_vault_s_tag_is_hmac_sha256_under_a_key_derived_from_its_own_by_its_label() {
        assert_eq!(super::TAG_LABEL, b"atomos vault tag");
        let vault_key = SecretBox::new(Box::new([5; KEY]));
        let key = super::TagKey::of(KeyKind::MachineVaultTag, &vault_key).expect("derived");
        let lines = "atomos vault\nevery line above\n";
        let tagged = key.tagged(lines.to_owned()).expect("tagged");
        let (above, last) = tagged.split_at(lines.len());
        assert_eq!(above, lines);
        let tag = super::tag_read(
            last.strip_prefix("tag ")
                .and_then(|tag| tag.strip_suffix('\n'))
                .expect("its last line"),
            lines,
        )
        .expect("a tag");
        assert_eq!(
            atomos_hexadecimal::encode(tag.tag),
            "4bf99fb04864828d9a53ff96562ebdcf170e695bf96083632c9e8cef5284b91e"
        );
        // Under the vault's key itself, the tag would be
        // 82daf94d81ba496015aff8ab9d19595c15f2d0959140d7bbc9b9779233a4be1b.
        assert_ne!(
            atomos_hexadecimal::encode(tag.tag),
            "82daf94d81ba496015aff8ab9d19595c15f2d0959140d7bbc9b9779233a4be1b"
        );
        assert_eq!(key.holds(&tag).ok(), Some(true));
        // Over any other lines, or any other byte of it, it holds no more.
        let mut other =
            super::tag_read(&super::encode_unpadded(&tag.tag), "atomos vault\n").expect("a tag");
        assert_eq!(key.holds(&other).ok(), Some(false));
        other.over = lines.as_bytes().to_vec();
        other.tag[0] ^= 1;
        assert_eq!(key.holds(&other).ok(), Some(false));
        // A key of a kind the register derives for no vault's tag is none,
        // said as the MAC said it.
        let Err(refused) = super::TagKey::of(KeyKind::Pool, &vault_key) else {
            panic!("a pool's key made a vault's tag key");
        };
        assert!(
            matches!(&refused, Error::Unusable { what }
                if what.starts_with("a key derived for a MAC of a kind the register")),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-VAULT-372; decision 0082, decision 0012 as amended
    /// 2027-01-01. Technique: partition, by the kind of vault. Oracle:
    /// specification.
    ///
    /// A vault that ends with a seal, as every vault of an atomos before
    /// this one did, is said for what it is as it is read -- before a
    /// passphrase is asked or a key derived -- whether it is a machine's
    /// vault or a device's, and never taken for damage or a wrong key.
    #[test]
    fn a_vault_ended_by_a_seal_is_refused_as_an_atomos_before_s_as_it_is_read() {
        let sealed_before = format!(
            "sealed {}",
            atomos_cryptography::base64::encode_unpadded(&[9; 28])
        );
        let build_time = format!(
            "{}{sealed_before}\n",
            write(head(&a_key()), &BTreeMap::new())
        );
        let device = format!(
            "{}{sealed_before}\n",
            write(super::device_head(&[1; WRAPPED]), &BTreeMap::new())
        );
        for refused in [
            read(&build_time).map(|_| ()),
            super::read_device(&device).map(|_| ()),
        ] {
            let Err(error) = refused else {
                panic!("a vault ended by a seal was read");
            };
            let said = atomos_error::said(&error);
            assert!(matches!(error, Error::Untagged), "{said}");
            assert!(
                said.contains("ends with a seal, as an atomos before ended one")
                    && said.contains("decision 0082"),
                "{said}"
            );
        }
        // A seal of before anywhere but last is no vault of before: damage.
        let inside = format!(
            "{}{sealed_before}\ntag {}\n",
            write(head(&a_key()), &BTreeMap::new()),
            atomos_cryptography::base64::encode_unpadded(&A_TAG)
        );
        let Err(Error::Damaged { what }) = read(&inside).map(|_| ()) else {
            panic!("a seal of before inside a vault was not said as damage");
        };
        assert!(what.contains("is not the last"), "{what}");
    }

    #[test]
    fn a_name_is_a_name_and_not_a_sentence() {
        for good in ["a", "wlan_office", "pppoe-isp", "key9"] {
            usable_name(good)
                .unwrap_or_else(|error| panic!("{good}: {}", atomos_error::said(&error)));
        }
        for (bad, expected) in [
            ("", "empty"),
            ("Wlan", "lowercase"),
            ("with space", "lowercase"),
            ("with\ttab", "lowercase"),
            // A letter that is not ASCII, written as an escape because §1
            // says this repository is ASCII English throughout.
            ("schl\u{fc}ssel", "lowercase"),
        ] {
            let Err(error) = usable_name(bad) else {
                panic!("{bad:?} is not a name");
            };
            assert!(
                error.to_string().contains(expected),
                "for {bad:?}: {}",
                atomos_error::said(&error)
            );
        }
        let long = "a".repeat(65);
        assert!(usable_name(&long).is_err());
    }

    /// Verifies: REQ-VAULT-15. Technique: three-value boundary of a name's
    /// length. Oracle: the refusal's own words -- "a name is 1 to 64
    /// characters" -- so 63 and 64 are names, and 65 is longer than one.
    #[test]
    fn a_name_is_at_most_64_characters_long() {
        for length in [63, 64] {
            assert!(usable_name(&"a".repeat(length)).is_ok(), "{length}");
        }
        let Err(error) = usable_name(&"a".repeat(65)) else {
            panic!("65 characters are no name");
        };
        assert!(
            error.to_string().contains("longer than a name"),
            "{}",
            atomos_error::said(&error)
        );
    }

    mod properties {
        //! The reader against text nobody wrote (§7: every parser boundary): it
        //! reads or it refuses, and what was written is what is read.

        use std::collections::BTreeMap;

        use proptest::prelude::*;

        use crate::format::{
            DEVICE_MAGIC, Error, MAGIC, WRAPPED, device_head, head, read, read_device, with_tag,
            write,
        };

        /// One line of something that looks like a vault, often enough that the
        /// reader gets past its first checks.
        fn line() -> impl Strategy<Value = String> {
            prop_oneof![
                Just(MAGIC.to_owned()),
                "tag [A-Za-z0-9+/=]{0,48}",
                "sealed [A-Za-z0-9+/=]{0,40}",
                "\\$argon2id\\$v=19\\$m=[0-9]{1,7},t=[0-9]{1,2},p=[0-9]{1,2}\\$[A-Za-z0-9+/]{0,30}",
                "[A-Za-z0-9+/=]{0,80}",
                "[a-z0-9_-]{0,12}\t[A-Za-z0-9+/=]{0,40}",
                ".{0,40}",
            ]
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]
            #[test]
            fn any_text_is_read_or_refused_and_nothing_else(
                lines in prop::collection::vec(line(), 0..8)
            ) {
                let _ = read(&lines.join("\n"));
                let _ = read_device(&lines.join("\n"));
            }

            #[test]
            fn a_master_key_wrapped_in_another_size_is_refused_as_it_is_read(
                size in (0..2 * WRAPPED).prop_filter("another size", |size| *size != WRAPPED),
            ) {
                let lines = write(device_head(&vec![1; size]), &BTreeMap::new());
                let read = read_device(&with_tag(lines, &super::A_TAG));
                let expected = format!("sealed in {size} bytes, where one is sealed in {WRAPPED}");
                prop_assert!(
                    matches!(&read, Err(Error::Damaged { what }) if what.contains(&expected)),
                    "{:?}", read.map(|_| ())
                );
            }

            #[test]
            fn what_is_written_is_what_is_read(
                entries in prop::collection::btree_map(
                    "[a-z0-9_-]{1,12}",
                    prop::collection::vec(any::<u8>(), 0..64),
                    0..5,
                ),
            ) {
                let key = super::a_key();
                let file = read(&with_tag(write(head(&key), &entries), &super::A_TAG))
                    .expect("it reads back");
                prop_assert_eq!(file.key, key);
                prop_assert_eq!(file.entries, entries.into_iter().collect::<BTreeMap<_, _>>());
            }

            /// Verifies: REQ-VAULT-370, REQ-VAULT-54. Technique: partition,
            /// property. Oracle: specification (decision 0033 as amended
            /// 2026-12-25: a device vault's first line is `atomos device
            /// vault`, and a file is read as one kind of vault alone). A
            /// device vault's file, its first line any text -- the first
            /// lines of a machine's vault and of a project's, and the one
            /// this atomos wrote before the rename, among them -- is read
            /// exactly when that line is the device vault's, and refused for
            /// its first line otherwise.
            #[test]
            fn a_device_vault_is_read_under_its_own_first_line_alone(
                first in prop_oneof![
                    Just(DEVICE_MAGIC.to_owned()),
                    Just(MAGIC.to_owned()),
                    Just(crate::project::MAGIC.to_owned()),
                    Just("atomos runtime vault".to_owned()),
                    "atomos [a-z ]{0,16}",
                    "[^\n]{0,40}",
                ],
                wrapped in prop::collection::vec(any::<u8>(), WRAPPED),
            ) {
                let written = with_tag(
                    write(device_head(&wrapped), &BTreeMap::new()),
                    &super::A_TAG,
                );
                let (_, rest) = written.split_once('\n').expect("a first line");
                let read = read_device(&format!("{first}\n{rest}"));
                if first == DEVICE_MAGIC {
                    let file = read.expect("its own first line reads");
                    prop_assert_eq!(file.key, wrapped);
                } else {
                    prop_assert!(
                        matches!(
                            &read,
                            Err(Error::Damaged { what })
                                if what == "the first line is not \"atomos device vault\""
                        ),
                        "{first:?}: {:?}",
                        read.map(|_| ())
                    );
                }
            }
        }
    }

    #[test]
    fn a_key_the_cryptography_would_not_make_is_said_as_it_said_it() {
        // Verifies: the vault's keys are made by their kinds (M4.62), and a
        // refusal reaches the caller in the cryptography's own words, a
        // kind's refusal as one and never as the machine's randomness.
        // Technique: specification-based (oracle: `random::Unmade::Kind`'s
        // words).
        let refusal = random::key(atomos_cryptography::policy::keys::KeyKind::Administrator)
            .expect_err("an administrator's key is no symmetric key");
        let error = Error::from(refusal);
        assert!(
            matches!(&error, Error::Unusable { what }
                if what == "an administrator's own key is not made as a symmetric key"),
            "{}",
            atomos_error::said(&error)
        );
    }
}
