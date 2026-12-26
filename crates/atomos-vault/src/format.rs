// SPDX-License-Identifier: Apache-2.0

//! The file: what is on each line, and what a broken one says.
//!
//! Text, one entry per line, entry names in the clear. The reasoning is
//! [decision 0012](../../../docs/decisions/0012-the-vault-format.md); what is
//! here is the reading and the writing of it, and the refusals.

use std::collections::BTreeMap;

use atomos_cryptography::password::{self, Cost, PHC_NAME, SALT, VERSION};
use atomos_cryptography::{random, seal};
use atomos_secret::{KEY, Key, SecretBox};

/// Base64 without its padding, which is what a PHC string uses and what keeps a
/// `=` out of a file that is read by people: OpenSSL's, the padding taken off
/// and put back.
pub(crate) mod base64 {
    /// `bytes`, written.
    pub(crate) fn encode(bytes: &[u8]) -> String {
        let mut text = atomos_cryptography::base64::encode(bytes);
        text.truncate(text.trim_end_matches('=').len());
        text
    }

    /// What `text` says, if it is written as [`encode`] writes it, and
    /// nothing otherwise. OpenSSL's decoder takes more -- white space,
    /// padding, bits a writer leaves zero -- and a reader that accepted more
    /// shapes than this writes would be one accepting shapes nothing here
    /// produces.
    pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
        let alphabet = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/';
        if text.len() % 4 == 1 || !text.bytes().all(alphabet) {
            return None;
        }
        let padded = format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4));
        let bytes = atomos_cryptography::base64::decode(&padded).ok()?;
        (encode(&bytes) == text).then_some(bytes)
    }
}

/// The first line of every vault, which is how one is recognised. What it is,
/// not which atomos wrote it: a vault carries no version (§13a).
pub(crate) const MAGIC: &str = "atomos vault";

/// What the first line of a device vault says (Q-128) -- and what
/// its master key is sealed against, as the build-time vault's is sealed
/// against its header.
pub(crate) const DEVICE_MAGIC: &str = "atomos device vault";

/// Which half of the vault a file is (decision 0012): the one a build
/// carries, opened with a passphrase, or the one a machine keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Half {
    /// The build-time vault: its first line, then the header that says how
    /// its key is derived from a passphrase.
    Build,
    /// A device vault: its first line alone, its key derived from
    /// the build-time vault's master key.
    Device,
}

/// What the last line of a vault starts with: its seal, over every
/// line above it. A space, which an entry line never has before its tab, so the
/// seal can never be read as an entry -- whatever an entry is called.
pub(crate) const SEAL: &str = "sealed ";

/// The size of a wrapped master key: the seal's nonce, the key and the tag.
pub(crate) const WRAPPED: usize = seal::NONCE + KEY + seal::TAG;

/// What the seal is computed over, before the lines: so that it can never be
/// taken for an entry's own seal, whose associated data is the entry's name.
const SEALED_AS: &[u8] = b"atomos vault seal\n";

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

    /// The file is not what its seal was made over.
    #[error(
        "the vault does not match its own seal: a line in it was changed, added, taken away, or \
         put back from another version of the file. Nothing in it is used, because which line \
         is not what it says cannot be told. Restore the vault from a copy that opens, or set \
         the entries again in a new one (Q-100)"
    )]
    Unsealed,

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

    /// The machine could not do something this needs.
    #[error("{what}")]
    Unusable {
        /// What it could not do.
        what: String,
    },
}

/// A vault as it was read, before anything is opened.
///
/// No `Debug`: it holds the wrapped key and every ciphertext, which the vault's
/// own `Debug` keeps out of logs for a reason.
pub(crate) struct File {
    /// The parameter line, which is also what the master key is sealed
    /// against.
    pub(crate) header: String,
    /// The master key, still wrapped.
    pub(crate) wrapped: Vec<u8>,
    /// The entries, still sealed, by name.
    pub(crate) entries: BTreeMap<String, Vec<u8>>,
    /// The seal over the whole file.
    pub(crate) seal: Seal,
}

/// A vault's seal, and the text it was made over.
pub(crate) struct Seal {
    /// The nonce and the tag.
    pub(crate) sealed: Vec<u8>,
    /// Every line above it, as written, under [`SEALED_AS`].
    pub(crate) over: Vec<u8>,
}

/// What a seal is made over, for a vault's lines above it.
pub(crate) fn covered(lines: &str) -> Vec<u8> {
    let mut over = SEALED_AS.to_vec();
    over.extend_from_slice(lines.as_bytes());
    over
}

/// The header line for a cost and a salt, in PHC form.
pub(crate) fn header(cost: Cost, salt: &[u8]) -> String {
    format!(
        "${PHC_NAME}$v={VERSION}$m={},t={},p={}${}",
        cost.memory(),
        cost.passes(),
        cost.lanes(),
        base64::encode(salt)
    )
}

/// The cost and the salt a header carries.
///
/// Hand-read rather than through a PHC parser: what is needed is three numbers
/// and some bytes, and a parser that accepted more shapes than this writes
/// would be a parser accepting shapes nothing here produces.
pub(crate) fn parameters(header: &str) -> Result<(Cost, Vec<u8>), Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };

    let mut parts = header.split('$');
    // A PHC string starts with an empty field, because it starts with `$`.
    if parts.next() != Some("") || parts.next() != Some(PHC_NAME) {
        return Err(damaged("the header does not say argon2id"));
    }
    if parts.next() != Some(format!("v={VERSION}").as_str()) {
        return Err(damaged("the header is not Argon2 version 19"));
    }

    let written = parts
        .next()
        .ok_or_else(|| damaged("the header has no parameters"))?;
    let salt = parts
        .next()
        .ok_or_else(|| damaged("the header has no salt"))?;

    // As three answers rather than one accumulator: a header that leaves one
    // out is a header that is missing something, not one asking for zero.
    let (mut memory, mut passes, mut lanes) = (None, None, None);
    for parameter in written.split(',') {
        let (name, value) = parameter
            .split_once('=')
            .ok_or_else(|| damaged("a parameter with no value"))?;
        let value: u32 = value
            .parse()
            .map_err(|_| damaged("a parameter that is not a number"))?;
        match name {
            "m" => memory = Some(value),
            "t" => passes = Some(value),
            "p" => lanes = Some(value),
            _ => return Err(damaged("a parameter this version does not know")),
        }
    }
    let (Some(memory), Some(passes), Some(lanes)) = (memory, passes, lanes) else {
        return Err(damaged("the header leaves out one of m, t and p"));
    };
    let cost = Cost::new(memory, passes, lanes);

    let salt = base64::decode(salt).ok_or_else(|| damaged("the salt is not base64"))?;
    if salt.len() < SALT {
        return Err(damaged("the salt is shorter than a salt"));
    }
    Ok((cost, salt))
}

/// A fresh salt for a header: public randomness, of the length the policy
/// asks for.
pub(crate) fn salt() -> Result<[u8; SALT], Error> {
    Ok(random::public_array::<SALT>()?)
}

/// The key a passphrase opens a vault with, at the cost and under the salt
/// `header` carries.
///
/// The parameters come out of the header, which is also what the result is
/// bound to: a header edited to ask for a cheaper derivation produces a
/// different key and therefore does not unwrap anything -- one refusal,
/// before the floor's.
pub(crate) fn derive(passphrase: &SecretBox<str>, header: &str) -> Result<Key, Error> {
    let (cost, salt) = parameters(header)?;
    Ok(password::derive(
        passphrase,
        cost,
        password::Salt::new(&salt)?,
    )?)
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

/// Read a vault file of one half into its parts: its header is the line its
/// master key is sealed against.
pub(crate) fn read(written: &str, half: Half) -> Result<File, Error> {
    let damaged = |what: &str| Error::Damaged {
        what: what.to_owned(),
    };

    // Each line with where it starts, so that the seal can be checked over
    // exactly the text above it.
    let mut lines = written
        .split_inclusive('\n')
        .scan(0, |at: &mut usize, raw: &str| {
            let start = *at;
            *at += raw.len();
            Some((start, raw.strip_suffix('\n').unwrap_or(raw)))
        });
    let mut next = || lines.next().map(|(_, line)| line);
    let header = match half {
        Half::Build => {
            if next() != Some(MAGIC) {
                return Err(damaged("the first line is not \"atomos vault\""));
            }
            let header = next()
                .ok_or_else(|| damaged("there is no header line"))?
                .to_owned();
            // Read for its shape here, so that a file that cannot work says
            // so before anybody is asked for a passphrase.
            let _ = parameters(&header)?;
            header
        }
        Half::Device => {
            if next() != Some(DEVICE_MAGIC) {
                return Err(damaged("the first line is not \"atomos device vault\""));
            }
            DEVICE_MAGIC.to_owned()
        }
    };

    let wrapped = next().ok_or_else(|| damaged("there is no master key line"))?;
    let wrapped =
        base64::decode(wrapped).ok_or_else(|| damaged("the master key line is not base64"))?;
    // Told as the file is read, before any key is derived or tried: a vault
    // sealed otherwise -- by an atomos before, which is not read (decision
    // 0082) -- costs no derivation and is never taken for a wrong passphrase
    // or key.
    if wrapped.len() != WRAPPED {
        return Err(Error::Damaged {
            what: format!(
                "the master key is not the size a key is: it is wrapped in {} bytes, where this \
                 atomos wraps one in {WRAPPED} -- a vault sealed by an atomos before is not read \
                 (decision 0082)",
                wrapped.len()
            ),
        });
    }

    let mut entries = BTreeMap::new();
    let mut seal = None;
    for (number, (start, line)) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        if seal.is_some() {
            return Err(damaged(
                "there is something after the seal, which is the last line",
            ));
        }
        if let Some(written_seal) = line.strip_prefix(SEAL) {
            seal = Some(Seal {
                sealed: base64::decode(written_seal)
                    .ok_or_else(|| damaged("the seal is not base64"))?,
                over: covered(&written[..start]),
            });
            continue;
        }
        let (name, sealed_entry) = line.split_once(SEPARATOR).ok_or_else(|| Error::Damaged {
            what: format!("entry {} has no tab in it", number + 1),
        })?;
        usable_name(name)?;
        let sealed_entry = base64::decode(sealed_entry).ok_or_else(|| Error::Damaged {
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
    let seal = seal.ok_or_else(|| {
        damaged(
            "a vault ends with its seal, and this one does not: it was cut short, or the seal \
             was taken away",
        )
    })?;

    Ok(File {
        header,
        wrapped,
        entries,
        seal,
    })
}

/// A vault's lines as they are written down, all but the seal: what the seal
/// is made over, and what [`with_seal`] ends.
pub(crate) fn write(
    half: Half,
    header: &str,
    wrapped: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
) -> String {
    let mut out = String::with_capacity(entries.len() * 96 + 256);
    // The device vault's header is its first line, written once.
    match half {
        Half::Build => {
            out.push_str(MAGIC);
            out.push('\n');
            out.push_str(header);
        }
        Half::Device => out.push_str(DEVICE_MAGIC),
    }
    out.push('\n');
    out.push_str(&base64::encode(wrapped));
    out.push('\n');

    // In name order, because a map's order is not a decision anybody made and
    // the same content has to be the same bytes (§13).
    for (name, sealed) in entries {
        out.push_str(name);
        out.push(SEPARATOR);
        out.push_str(&base64::encode(sealed));
        out.push('\n');
    }
    out
}

/// A vault's lines, ended with the seal made over them.
pub(crate) fn with_seal(mut lines: String, seal: &[u8]) -> String {
    lines.push_str(SEAL);
    lines.push_str(&base64::encode(seal));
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

    use atomos_cryptography::password::{self, Cost};
    use atomos_cryptography::{random, seal};

    use super::{
        Error, Half, MAGIC, WRAPPED, base64, header, parameters, read, usable_name, with_seal,
        write,
    };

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

    /// A header a test can use, at the floor.
    fn a_header() -> String {
        header(Cost::FLOOR, &[7u8; 16])
    }

    #[test]
    fn base64_is_rfc_4648_s_without_its_padding() {
        // RFC 4648 section 10's vectors, the padding taken off.
        for (bytes, text) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64::encode(bytes.as_bytes()), text);
            assert_eq!(base64::decode(text).as_deref(), Some(bytes.as_bytes()));
        }
    }

    #[test]
    fn base64_is_read_only_as_it_is_written() {
        // Each of these OpenSSL's decoder alone would take, or say something
        // of: the padding, white space inside or around, the URL alphabet, a
        // character too many, and bits past the last byte that are not zero.
        for text in [
            "Zg==", "Zm8=", "Zm9v Yg", "Zm9v\nYg", " Zm9v", "Zm9v\n", "Zm-_", "Zm9vY", "Zh", "Zm9",
        ] {
            assert_eq!(base64::decode(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_header_says_the_three_parameters_and_the_salt() {
        let written = a_header();
        assert!(
            written.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "{written}"
        );

        let (cost, salt) = parameters(&written).expect("read back");
        assert_eq!(cost, Cost::FLOOR);
        assert_eq!(salt, [7u8; 16]);
    }

    #[test]
    fn a_header_that_is_not_one_says_what_is_wrong_with_it() {
        for (broken, expected) in [
            (
                "$argon2i$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "argon2id",
            ),
            (
                "$argon2id$v=16$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "version",
            ),
            (
                "$argon2id$v=19$m=65536,t=3,q=4$AAAAAAAAAAAAAAAAAAAAAA",
                "does not know",
            ),
            (
                "$argon2id$v=19$m=lots,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "not a number",
            ),
            (
                "$argon2id$v=19$m,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA",
                "no value",
            ),
            ("$argon2id$v=19$m=65536,t=3,p=4$not base64!", "base64"),
            ("$argon2id$v=19$m=65536,t=3,p=4$AAAA", "shorter than a salt"),
            ("$argon2id$v=19$m=65536,t=3,p=4", "no salt"),
            ("", "argon2id"),
        ] {
            let Err(Error::Damaged { what }) = parameters(broken) else {
                panic!("{broken:?} is not a header");
            };
            assert!(what.contains(expected), "for {broken:?}: {what}");
        }
    }

    #[test]
    fn a_file_is_its_header_its_key_and_a_line_for_each_entry() {
        let mut entries = BTreeMap::new();
        entries.insert("second".to_owned(), vec![2u8; 8]);
        entries.insert("first".to_owned(), vec![1u8; 8]);

        let lines = write(Half::Build, &a_header(), &[9u8; WRAPPED], &entries);
        let written = with_seal(lines.clone(), &[3u8; 40]);
        let read_lines: Vec<&str> = written.lines().collect();
        assert_eq!(read_lines[0], MAGIC);
        assert_eq!(read_lines[1], a_header());
        assert_eq!(read_lines.len(), 6);
        // In name order, whatever order they were added in: the entries are a
        // map ordered by name, so the same entries are the same bytes.
        assert!(
            read_lines[3].starts_with("first\t"),
            "in name order: {written}"
        );
        assert!(read_lines[4].starts_with("second\t"), "{written}");
        // And the seal last, over every line above it.
        assert!(read_lines[5].starts_with("sealed "), "{written}");

        let back = read(&written, Half::Build).expect("read back");
        assert_eq!(back.entries.len(), 2);
        assert_eq!(back.entries["first"], vec![1u8; 8]);
        assert_eq!(back.wrapped, vec![9u8; WRAPPED]);
        assert_eq!(back.seal.sealed, vec![3u8; 40]);
        assert_eq!(back.seal.over, super::covered(&lines));

        // Without its seal it is no vault: nothing is read that a seal does
        // not cover.
        let Err(unsealed) = read(&lines, Half::Build) else {
            panic!("a vault with no seal");
        };
        assert!(
            unsealed.to_string().contains("ends with its seal"),
            "{}",
            atomos_error::said(&unsealed)
        );
    }

    #[test]
    fn a_file_that_is_not_a_vault_says_so_before_anybody_is_asked_for_a_passphrase() {
        // The master key as this atomos wraps one, where a case is about a
        // line after it.
        let key = base64::encode(&[0u8; WRAPPED]);
        let head = "atomos vault\n$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA";
        for (broken, expected) in [
            ("something else entirely\n".to_owned(), "first line"),
            ("atomos vault 2\n".to_owned(), "first line"),
            ("atomos vault 1\n".to_owned(), "first line"),
            ("atomos vault\n".to_owned(), "no header line"),
            (format!("{head}\n"), "no master key"),
            (
                format!("{head}\nnot base64!\n"),
                "master key line is not base64",
            ),
            (format!("{head}\n{key}\nno tab here\n"), "has no tab"),
            (format!("{head}\n{key}\nname\tnot base64!\n"), "not base64"),
            (
                format!("{head}\n{key}\nname\tAAAA\n"),
                "ends with its seal, and this one does not",
            ),
            (
                format!("{head}\n{key}\nsealed AAAA\nname\tAAAA\n"),
                "something after the seal",
            ),
            (
                format!("{head}\n{key}\nsealed not!\n"),
                "seal is not base64",
            ),
            (
                format!("{head}\nAAAA\nsealed AAAA\n"),
                "wrapped in 3 bytes, where this atomos wraps one in 60",
            ),
        ] {
            let Err(error) = read(&broken, Half::Build) else {
                panic!("{broken:?} is not a vault");
            };
            assert!(
                error.to_string().contains(expected),
                "for {broken:?}: {}",
                atomos_error::said(&error)
            );
        }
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

    mod properties {
        //! The reader against text nobody wrote (§7: every parser boundary): it
        //! reads or it refuses, and what was written is what is read.

        use std::collections::BTreeMap;

        use atomos_cryptography::password::Cost;
        use proptest::prelude::*;

        use crate::format::{
            DEVICE_MAGIC, Error, Half, MAGIC, WRAPPED, base64, header, read, with_seal, write,
        };

        /// One line of something that looks like a vault, often enough that the
        /// reader gets past its first checks.
        fn line() -> impl Strategy<Value = String> {
            prop_oneof![
                Just(MAGIC.to_owned()),
                "sealed [A-Za-z0-9+/=]{0,40}",
                "\\$argon2id\\$v=19\\$m=[0-9]{1,7},t=[0-9]{1,2},p=[0-9]{1,2}\\$[A-Za-z0-9+/]{0,30}",
                "[A-Za-z0-9+/=]{0,40}",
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
                let _ = read(&lines.join("\n"), Half::Build);
            }

            #[test]
            fn base64_reads_back_what_it_wrote_and_each_text_as_one_thing(
                bytes in prop::collection::vec(any::<u8>(), 0..96),
                text in "[A-Za-z0-9+/=\n ]{0,24}",
            ) {
                prop_assert_eq!(base64::decode(&base64::encode(&bytes)), Some(bytes));
                // Whatever text is read is the one way of writing what it says.
                if let Some(read) = base64::decode(&text) {
                    prop_assert_eq!(base64::encode(&read), text);
                }
            }

            #[test]
            fn a_master_key_wrapped_in_another_size_is_refused_as_it_is_read(
                size in (0..2 * WRAPPED).prop_filter("another size", |size| *size != WRAPPED),
            ) {
                let lines = write(Half::Build, &header(Cost::FLOOR, &[7u8; 16]), &vec![1; size], &BTreeMap::new());
                let read = read(&with_seal(lines, &[5u8; 40]), Half::Build);
                let expected = format!("wrapped in {size} bytes, where this atomos wraps one in {WRAPPED}");
                prop_assert!(
                    matches!(&read, Err(Error::Damaged { what }) if what.contains(&expected)),
                    "{:?}", read.map(|_| ())
                );
            }

            #[test]
            fn what_is_written_is_what_is_read(
                wrapped in prop::collection::vec(any::<u8>(), WRAPPED),
                entries in prop::collection::btree_map(
                    "[a-z0-9_-]{1,12}",
                    prop::collection::vec(any::<u8>(), 0..64),
                    0..5,
                ),
            ) {
                let written = header(Cost::FLOOR, &[7u8; 16]);
                let file = read(
                    &with_seal(write(Half::Build, &written, &wrapped, &entries), &[5u8; 40]),
                    Half::Build,
                )
                    .expect("it reads back");
                prop_assert_eq!(file.header, written);
                prop_assert_eq!(file.wrapped, wrapped);
                prop_assert_eq!(file.entries, entries.into_iter().collect::<BTreeMap<_, _>>());
            }

            /// Verifies: REQ-VAULT-51, REQ-VAULT-54. Technique: partition,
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
                let written = with_seal(
                    write(Half::Device, DEVICE_MAGIC, &wrapped, &BTreeMap::new()),
                    &[5u8; 40],
                );
                let (_, rest) = written.split_once('\n').expect("a first line");
                let read = read(&format!("{first}\n{rest}"), Half::Device);
                if first == DEVICE_MAGIC {
                    let file = read.expect("its own first line reads");
                    prop_assert_eq!(file.header, DEVICE_MAGIC);
                    prop_assert_eq!(file.wrapped, wrapped);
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
