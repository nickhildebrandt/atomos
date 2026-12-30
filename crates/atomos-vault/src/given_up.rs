// SPDX-License-Identifier: Apache-2.0

//! A device vault given up by an administrator's named act (decision 0033 as
//! amended 2026-12-28, the coordinator's word of 2026-12-29;
//! D-20261225-0413-3): what the act asks and what the machine answers, read
//! and written here alone, by every side.
//!
//! The device vault a machine made once, and lost since -- or could not make
//! at this start -- is refused and never made anew by itself. An
//! administrator gives it up by `atomos machine forfeit`, which reaches the
//! machine through its receiver (decision 0098) as an administrator the
//! image lists:
//!
//! 1. it asks [`Asked::Statement`]: the machine answers what giving it up
//!    loses ([`Statement`]), with the id its keyring gave the refused device
//!    vault at this start ([`Id`]) -- or why it is not given up, where it is
//!    not lost;
//! 2. the administrator is told that, and types the machine's name;
//! 3. it asks [`Asked::GiveUp`] with a [`Signed`] request: the machine and
//!    that id ([`Forfeit`]), signed by the administrator's key. The receiver
//!    takes it only where the key that signed it is the one it admitted and
//!    it names this machine; the keyring only where it names the id of the
//!    device vault it refuses now, which it gives up once -- a request is
//!    good once, and never again, at this start or any other. It records
//!    the act, keeps the request, gives the device vault up, makes it anew,
//!    empty, at once, and answers [`GIVEN_UP`].
//!
//! The receiver tells the keyring who asks ([`Request`]): the administrator
//! it admitted, never a name the connection says.
//!
//! ```text
//! administrator --"give-up" + signed--> receiver --"give-up ada" + signed--> keyring
//! administrator <------------------------------- "given-up" ---------------- keyring
//! ```
//!
//! ```
//! use atomos_vault::given_up::{Anew, Asked, Given, Id, Kind, Request, Statement};
//!
//! let request = Request {
//!     asked: Asked::Statement,
//!     administrator: "ada".to_owned(),
//! };
//! assert_eq!(request.written(), "statement ada\n");
//! assert_eq!(Request::read("statement ada\n"), Ok(request));
//!
//! let statement = Statement {
//!     kind: Kind::Lost,
//!     place: "/var/lib/atomos-keyring/vault/vault".into(),
//!     vault: Id::read("00112233445566778899aabbccddeeff").expect("an id"),
//!     given: vec![Given {
//!         name: "ssh_host_ed25519_key".to_owned(),
//!         anew: Anew::MadeBy("sshd-keygen.service".to_owned()),
//!     }],
//! };
//! assert_eq!(Statement::read(&statement.written()), Ok(statement));
//! ```

use std::fmt::Write as _;
use std::io::Read;
use std::path::PathBuf;

use crate::administrator::{self, PrivateKey, PublicKey, Signature};

/// What the machine answers where it gave the device vault up and made it
/// anew.
pub const GIVEN_UP: &str = "given-up";

/// What an administrator's signature over a [`Forfeit`] is made for: an
/// SSH signature's namespace (`PROTOCOL.sshsig`), so that a signature made
/// for anything else -- a commit, an approval -- gives no device vault up.
pub const NAMESPACE: &str = "atomos-device-vault-forfeit";

/// The longest name of an administrator a request carries: a name the image
/// lists is a few dozen bytes.
pub const LONGEST_ADMINISTRATOR: usize = 256;

/// The longest name of a machine a forfeit names: a host name is at most 63
/// bytes (RFC 1035 section 2.3.4).
pub const LONGEST_MACHINE: usize = 63;

/// The longest signed request: its three lines and the armoured signature
/// of an Ed25519 key, about 300 bytes, with room.
pub const LONGEST_SIGNED: usize = 2048;

/// The longest that is read of a request as one is asked or carried: the
/// word and a name, then a signed request.
pub const LONGEST_REQUEST: usize = LONGEST_ADMINISTRATOR + LONGEST_SIGNED + 32;

/// The longest statement: an entry's line is a few dozen bytes, and a
/// machine keeps one host key and three of each router pair member's.
pub const LONGEST_STATEMENT: usize = 64 * 1024;

/// What a forfeit's first line says, before what it names.
const FORFEIT: &str = "atomos device vault forfeit";

/// The last line of an armoured signature, which ends a signed request.
const ARMOUR_END: &str = "-----END SSH SIGNATURE-----";

/// The id a machine's keyring gives its device vault where it refuses it,
/// for this start alone: 16 random bytes, written as 32 lower-case
/// hexadecimal digits. A device vault that is lost has no id of its own
/// that could be read -- its file is gone, and a vault carries none (decision
/// 0012) --, so the refusal's is what a request names: it is drawn anew
/// for each refusal, and used up by the one give-up that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Id([u8; Id::BYTES]);

impl Id {
    /// How many random bytes it is.
    pub const BYTES: usize = 16;

    /// A new id, drawn from the system's random source.
    ///
    /// # Errors
    ///
    /// [`atomos_cryptography::random::Unavailable`] where the system has no
    /// randomness to give.
    pub fn drawn() -> Result<Self, atomos_cryptography::random::Unavailable> {
        atomos_cryptography::random::public_array().map(Self)
    }

    /// The id `written` says.
    ///
    /// # Errors
    ///
    /// [`Unread::Id`] where it is not 32 lower-case hexadecimal digits.
    pub fn read(written: &str) -> Result<Self, Unread> {
        atomos_hexadecimal::decode::<[u8; Self::BYTES]>(written)
            .map(Self)
            .map_err(|_| Unread::Id(written.to_owned()))
    }
}

impl std::fmt::Display for Id {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
    }
}

/// What an administrator signs to give a machine's device vault up: the
/// machine, by its name, and the id its keyring gave the device vault it
/// refuses ([`Id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forfeit {
    /// The machine, by its name in the project.
    pub machine: String,
    /// The id of the device vault given up.
    pub vault: Id,
}

impl Forfeit {
    /// What is signed: three lines -- what it is, the machine and the id.
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "{FORFEIT}\nmachine {}\nvault {}\n",
            self.machine, self.vault
        )
    }

    /// It, signed by `key` for [`NAMESPACE`].
    ///
    /// # Errors
    ///
    /// [`administrator::Error`] where the key cannot sign.
    pub fn signed(self, key: &PrivateKey) -> Result<Signed, administrator::Error> {
        let signature = Signature::made(key, NAMESPACE, self.message().as_bytes())?;
        Ok(Signed {
            forfeit: self,
            signature,
        })
    }

    /// The forfeit `message` says: its three lines, as [`Self::message`]
    /// writes them -- no more than three, as [`Signed::read`] hands it
    /// over, and what follows them is the signature's.
    fn read(message: &str) -> Result<Self, Unread> {
        let unread = || Unread::Forfeit(message.to_owned());
        let mut lines = message.lines();
        if lines.next() != Some(FORFEIT) {
            return Err(unread());
        }
        let machine = lines
            .next()
            .and_then(|line| line.strip_prefix("machine "))
            .filter(|machine| {
                !machine.is_empty()
                    && machine.len() <= LONGEST_MACHINE
                    && machine
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            .ok_or_else(unread)?;
        let vault = lines
            .next()
            .and_then(|line| line.strip_prefix("vault "))
            .ok_or_else(unread)?;
        Ok(Self {
            machine: machine.to_owned(),
            vault: Id::read(vault)?,
        })
    }
}

/// A [`Forfeit`] signed by an administrator's key: what is kept beside the
/// machine's records once it gave the device vault up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// What was signed.
    pub forfeit: Forfeit,
    /// The signature over it, for [`NAMESPACE`].
    pub signature: Signature,
}

impl Signed {
    /// The key that signed it.
    #[must_use]
    pub fn signer(&self) -> &PublicKey {
        self.signature.signer()
    }

    /// It written: the forfeit's lines, then the armoured signature and its
    /// newline.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{}{}\n", self.forfeit.message(), self.signature)
    }

    /// The signed request `written` says, its signature its signer's over
    /// the forfeit, made for [`NAMESPACE`].
    ///
    /// # Errors
    ///
    /// [`Unread`] where it is longer than [`LONGEST_SIGNED`], its first three
    /// lines no forfeit, what follows them no armoured signature, or the
    /// signature not its signer's over them for [`NAMESPACE`].
    pub fn read(written: &str) -> Result<Self, Unread> {
        if written.len() > LONGEST_SIGNED {
            return Err(Unread::Long(written.len()));
        }
        let split = written
            .match_indices('\n')
            .nth(2)
            .map_or(written.len(), |(at, _)| at + 1);
        let (message, armoured) = written.split_at(split);
        let forfeit = Forfeit::read(message)?;
        let signature = Signature::read(armoured)
            .and_then(|signature| {
                signature
                    .verify(NAMESPACE, forfeit.message().as_bytes())
                    .map(|()| signature)
            })
            .map_err(|error| Unread::Signature(atomos_error::said(&error)))?;
        let signed = Self { forfeit, signature };
        // One form: what reads is what it writes, so that the request kept is
        // byte for byte the one signed and carried.
        if signed.written() != written {
            return Err(Unread::Forfeit(message.to_owned()));
        }
        Ok(signed)
    }
}

/// What an administrator asks of a machine's device vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// What giving it up loses: nothing is changed.
    Statement,
    /// Give it up, as this request signed by an administrator's key says,
    /// and make it anew, empty.
    GiveUp(Signed),
}

impl Asked {
    /// The word it is asked by.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Statement => "statement",
            Self::GiveUp(_) => "give-up",
        }
    }

    /// It as the administrator's command line writes it to the receiver:
    /// its word on a line, then, for a give-up, the signed request.
    #[must_use]
    pub fn written(&self) -> String {
        match self {
            Self::Statement => format!("{}\n", self.word()),
            Self::GiveUp(signed) => format!("{}\n{}", self.word(), signed.written()),
        }
    }

    /// What `written` asks, as [`Self::written`] writes it.
    ///
    /// # Errors
    ///
    /// [`Unread`] where its first line is no word this asks by or ends no
    /// line, or a give-up's signed request does not read.
    pub fn read(written: &str) -> Result<Self, Unread> {
        let (word, rest) = written
            .split_once('\n')
            .ok_or_else(|| Unread::Unended(written.to_owned()))?;
        Self::of(word, rest)
    }

    /// What `word`, with `rest` after its line, asks.
    fn of(word: &str, rest: &str) -> Result<Self, Unread> {
        match word {
            "statement" if rest.is_empty() => Ok(Self::Statement),
            "give-up" => Signed::read(rest).map(Self::GiveUp),
            _ => Err(Unread::Word(word.to_owned())),
        }
    }
}

/// What the keyring is asked, as the receiver says it: what the
/// administrator it admitted asked, and their name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// What is asked.
    pub asked: Asked,
    /// The administrator the receiver admitted, by the name the image lists.
    pub administrator: String,
}

impl Request {
    /// The request: its word and the administrator's name on a line, then,
    /// for a give-up, the signed request.
    #[must_use]
    pub fn written(&self) -> String {
        let rest = match &self.asked {
            Asked::Statement => String::new(),
            Asked::GiveUp(signed) => signed.written(),
        };
        format!("{} {}\n{rest}", self.asked.word(), self.administrator)
    }

    /// The request `written` says.
    ///
    /// # Errors
    ///
    /// [`Unread`] where its first line is not a word this asks by, a space
    /// and a name of at most [`LONGEST_ADMINISTRATOR`] bytes and no control
    /// character, and its newline, or a give-up's signed request does not
    /// read.
    pub fn read(written: &str) -> Result<Self, Unread> {
        let (line, rest) = written
            .split_once('\n')
            .ok_or_else(|| Unread::Unended(written.to_owned()))?;
        let (word, administrator) = line
            .split_once(' ')
            .ok_or_else(|| Unread::Unnamed(line.to_owned()))?;
        if administrator.is_empty()
            || administrator.len() > LONGEST_ADMINISTRATOR
            || administrator.contains(char::is_control)
        {
            return Err(Unread::Unnamed(line.to_owned()));
        }
        Ok(Self {
            asked: Asked::of(word, rest)?,
            administrator: administrator.to_owned(),
        })
    }
}

/// What is read from `reader` of a question of the device vault, asked or
/// carried: its first line, and where that is a give-up's, every line after
/// it up to the end of the signed request's armour -- never more than
/// [`LONGEST_REQUEST`] bytes, and never past what the question says, so
/// that the answer follows on the same connection.
///
/// # Errors
///
/// What `reader` said.
pub fn taken(reader: &mut impl Read) -> Result<String, std::io::Error> {
    let mut taken = Vec::new();
    let mut byte = [0_u8; 1];
    let mut line = 0;
    while taken.len() < LONGEST_REQUEST && reader.read(&mut byte)? == 1 {
        taken.push(byte[0]);
        if byte[0] != b'\n' {
            continue;
        }
        let ended = &taken[line..taken.len() - 1];
        let first = line == 0;
        line = taken.len();
        if (first && !ended.starts_with(b"give-up")) || ended == ARMOUR_END.as_bytes() {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&taken).into_owned())
}

/// Why the device vault is refused, where giving it up is asked: the two
/// refusals it is given up from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Its file is not there, and its pool's record holds it made: made
    /// before, and lost.
    Lost,
    /// Its pool's record holds it planned, and its file could not be made at
    /// this start.
    NotMade,
}

impl Kind {
    /// The word it is said by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Lost => "lost",
            Self::NotMade => "not-made",
        }
    }
}

/// How what an entry held is had again once the device vault is given up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anew {
    /// Made anew by this unit, which made it and handed it to keep, as it
    /// next starts: a new key, which whoever trusted the old one sees.
    MadeBy(String),
    /// Issued anew by the keyring: a router pair member's certificate, its
    /// key or its authority.
    Issued,
}

/// An entry the device vault kept on this machine, given up with it, by
/// name and never by value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The entry's name.
    pub name: String,
    /// How it is had again.
    pub anew: Anew,
}

/// What giving a machine's device vault up loses, as the machine answers it
/// before anything is changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Why it is refused.
    pub kind: Kind,
    /// Its file.
    pub place: PathBuf,
    /// The id the keyring gave it at this start, which a give-up names.
    pub vault: Id,
    /// Every entry the machine's configuration has it keep, each given up.
    pub given: Vec<Given>,
}

impl Statement {
    /// The statement as lines: its refusal and its file, its id, then an
    /// entry a line, `made-by <unit> <entry>` or `issued <entry>`.
    #[must_use]
    pub fn written(&self) -> String {
        let mut written = format!(
            "{} {}\nvault {}\n",
            self.kind.word(),
            self.place.display(),
            self.vault
        );
        for given in &self.given {
            // Writing to a `String` cannot fail.
            let _ = match &given.anew {
                Anew::MadeBy(unit) => writeln!(written, "made-by {unit} {}", given.name),
                Anew::Issued => writeln!(written, "issued {}", given.name),
            };
        }
        written
    }

    /// The statement `written` says.
    ///
    /// # Errors
    ///
    /// [`Unread`] where it is longer than [`LONGEST_STATEMENT`], its first
    /// line no refusal and an absolute path, its second no id, or a line
    /// after them no entry -- a word, and names that hold neither a space
    /// nor a control character.
    pub fn read(written: &str) -> Result<Self, Unread> {
        if written.len() > LONGEST_STATEMENT {
            return Err(Unread::Long(written.len()));
        }
        let mut lines = written.lines();
        let first = lines.next().unwrap_or_default();
        let (kind, place) = first
            .split_once(' ')
            .and_then(|(word, place)| {
                let kind = [Kind::Lost, Kind::NotMade]
                    .into_iter()
                    .find(|kind| kind.word() == word)?;
                (place.starts_with('/') && !place.contains(char::is_control))
                    .then(|| (kind, PathBuf::from(place)))
            })
            .ok_or_else(|| Unread::Line(first.to_owned()))?;
        let second = lines.next().unwrap_or_default();
        let vault = second
            .strip_prefix("vault ")
            .ok_or_else(|| Unread::Line(second.to_owned()))
            .and_then(Id::read)?;
        let given = lines
            .map(|line| {
                let named = |name: &str| {
                    (!name.is_empty() && !name.contains(|c: char| c == ' ' || c.is_control()))
                        .then(|| name.to_owned())
                };
                let read = match line.split(' ').collect::<Vec<_>>().as_slice() {
                    ["made-by", unit, name] => {
                        named(unit).zip(named(name)).map(|(unit, name)| Given {
                            name,
                            anew: Anew::MadeBy(unit),
                        })
                    }
                    ["issued", name] => named(name).map(|name| Given {
                        name,
                        anew: Anew::Issued,
                    }),
                    _ => None,
                };
                read.ok_or_else(|| Unread::Line(line.to_owned()))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            kind,
            place,
            vault,
            given,
        })
    }
}

/// Why a request, a signed request or a statement was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// The word is none a device vault is asked by.
    #[error("{0:?} is nothing a device vault is asked: statement or give-up")]
    Word(String),
    /// The question ends before its first line does.
    #[error("{0:?} is no whole line")]
    Unended(String),
    /// The request names no administrator, or one no image lists.
    #[error("{0:?} names no administrator after what it asks")]
    Unnamed(String),
    /// It is longer than any a machine or an administrator writes.
    #[error("it is {0} bytes long, longer than any written")]
    Long(usize),
    /// A line of the statement says nothing it says.
    #[error("{0:?} is no line of a statement of what a device vault given up loses")]
    Line(String),
    /// What is said to be a device vault's id is none.
    #[error("{0:?} is no device vault's id: 32 lower-case hexadecimal digits")]
    Id(String),
    /// The lines of a signed request are no forfeit.
    #[error(
        "{0:?} is no forfeit of a device vault: `{FORFEIT}`, then `machine <name>` and `vault \
         <id>`, each on a line"
    )]
    Forfeit(String),
    /// The signature is not its signer's over the forfeit, for
    /// [`NAMESPACE`].
    #[error("its signature gives no device vault up: {0}")]
    Signature(String),
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Anew, Asked, Forfeit, Given, Id, Kind, LONGEST_ADMINISTRATOR, LONGEST_REQUEST,
        LONGEST_STATEMENT, NAMESPACE, Request, Signed, Statement, Unread, taken,
    };
    use crate::administrator::{PrivateKey, Signature};

    /// A name a table or an image says: no space, no control character.
    fn name() -> impl Strategy<Value = String> {
        "[a-z0-9_@.-]{1,40}"
    }

    /// An administrator's key, made once for every case.
    fn key() -> &'static PrivateKey {
        static KEY: std::sync::OnceLock<PrivateKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| PrivateKey::generate().expect("a key"))
    }

    /// `machine`'s device vault `vault` forfeited, signed by [`key`].
    fn signed(machine: &str, vault: [u8; Id::BYTES]) -> Signed {
        Forfeit {
            machine: machine.to_owned(),
            vault: Id(vault),
        }
        .signed(key())
        .expect("signed")
    }

    /// Lines of the forms the readers read, and of none, each its
    /// newline or not: text that reaches past every reader's first line.
    fn lines() -> impl Strategy<Value = String> {
        let line = prop_oneof![
            "statement [a-z ]{0,8}",
            "give-up [a-z]{0,8}",
            "(lost|not-made|gone) /[a-z/]{0,12}",
            "vault [0-9a-f]{31,33}",
            "made-by [a-z.]{0,8} [a-z_ ]{0,8}",
            "issued [a-z_]{0,8}",
            "\\PC{0,20}",
        ];
        prop::collection::vec((line, any::<bool>()), 0..6).prop_map(|lines| {
            lines
                .into_iter()
                .map(|(line, ended)| if ended { line + "\n" } else { line })
                .collect()
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique:
        /// property-based round trip over every request the receiver
        /// writes, statements and signed give-ups. Oracle: the request read
        /// back is the one written, and so is what is taken of it off a
        /// stream that goes on after it.
        #[test]
        fn a_request_reads_back_as_it_was_written(
            give_up in proptest::option::of(("[a-z0-9-]{1,63}", any::<[u8; Id::BYTES]>())),
            administrator in "[^\\p{Cc}]{1,64}",
        ) {
            let request = Request {
                asked: give_up.map_or(Asked::Statement, |(machine, vault)| {
                    Asked::GiveUp(signed(&machine, vault))
                }),
                administrator,
            };
            let written = request.written();
            prop_assert_eq!(Request::read(&written), Ok(request.clone()));
            let followed = format!("{written}what follows on the connection\n");
            prop_assert_eq!(taken(&mut followed.as_bytes()).expect("read"), written);
            let asked = request.asked.written();
            prop_assert_eq!(Asked::read(&asked), Ok(request.asked));
        }

        /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique:
        /// property-based round trip over every statement the keyring
        /// writes. Oracle: the statement read back is the one written.
        #[test]
        fn a_statement_reads_back_as_it_was_written(
            lost in any::<bool>(),
            place in "/[^\\p{Cc}]{0,60}",
            vault in any::<[u8; Id::BYTES]>(),
            given in proptest::collection::vec((name(), proptest::option::of(name())), 0..12),
        ) {
            let statement = Statement {
                kind: if lost { Kind::Lost } else { Kind::NotMade },
                place: place.into(),
                vault: Id(vault),
                given: given
                    .into_iter()
                    .map(|(name, unit)| Given {
                        name,
                        anew: unit.map_or(Anew::Issued, Anew::MadeBy),
                    })
                    .collect(),
            };
            prop_assert_eq!(Statement::read(&statement.written()), Ok(statement));
        }

        /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique:
        /// property-based, text of the readers' lines and of none, read as
        /// a request, a signed request and a statement. Oracle: what is
        /// read is either refused or writes back to the very text it was
        /// read from -- no input is taken for more or other than it says.
        #[test]
        fn whatever_is_read_says_what_it_was_read_from(text in lines()) {
            if let Ok(request) = Request::read(&text) {
                prop_assert_eq!(request.written(), text.clone());
            }
            if let Ok(signed) = Signed::read(&text) {
                prop_assert_eq!(signed.written(), text.clone());
            }
            if let Ok(statement) = Statement::read(&text) {
                prop_assert_eq!(Statement::read(&statement.written()), Ok(statement));
            }
        }

        /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
        /// 2026-12-29, REQ-VAULT-358. Technique: property-based fault
        /// injection, one byte of a signed request's forfeit changed.
        /// Oracle: a request is its signer's over exactly what it names:
        /// another machine or another id is no request of theirs.
        #[test]
        fn a_signed_request_changed_in_what_it_names_is_refused(
            vault in any::<[u8; Id::BYTES]>(),
            at in 0_usize..8,
        ) {
            let written = signed("gw01", vault).written();
            let other = if at < 4 {
                written.replacen("machine gw01", &format!("machine gw0{}", at + 2), 1)
            } else {
                let mut other = vault;
                other[at] ^= 1;
                written.replacen(&Id(vault).to_string(), &Id(other).to_string(), 1)
            };
            prop_assert!(matches!(Signed::read(&other), Err(Unread::Signature(_))));
        }
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique: equivalence
    /// partitioning over the requests refused: no word known, no name, a name
    /// too long, a name with a control character, a statement followed by
    /// more. Oracle: specification -- the receiver names an administrator
    /// the image lists, on one line.
    #[test]
    fn a_request_is_a_word_known_and_one_name_on_one_line() {
        assert_eq!(
            Request::read("forget ada\n"),
            Err(Unread::Word("forget".to_owned()))
        );
        assert_eq!(
            Request::read("give-up ada"),
            Err(Unread::Unended("give-up ada".to_owned()))
        );
        assert_eq!(
            Request::read("give-up\n"),
            Err(Unread::Unnamed("give-up".to_owned()))
        );
        assert_eq!(
            Request::read("give-up \n"),
            Err(Unread::Unnamed("give-up ".to_owned()))
        );
        let long = format!("statement {}", "a".repeat(LONGEST_ADMINISTRATOR + 1));
        assert_eq!(
            Request::read(&format!("{long}\n")),
            Err(Unread::Unnamed(long.clone()))
        );
        assert_eq!(
            Request::read("statement ada\tlovelace\n"),
            Err(Unread::Unnamed("statement ada\tlovelace".to_owned()))
        );
        assert_eq!(
            Request::read("statement ada\nmore\n"),
            Err(Unread::Word("statement".to_owned()))
        );
        assert_eq!(
            Request::read("statement Ada Lovelace\n"),
            Ok(Request {
                asked: Asked::Statement,
                administrator: "Ada Lovelace".to_owned()
            })
        );
        assert!(matches!(
            Request::read("give-up ada\n"),
            Err(Unread::Forfeit(_))
        ));
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-358. Technique: equivalence partitioning over
    /// signed requests refused: unsigned, signed for another namespace,
    /// another key's signature over the same forfeit, a machine name no host
    /// name is, an id not of its form, a line more, its armour indented, and
    /// one longer than any.
    /// Oracle: specification -- a give-up is the forfeit of one machine's one
    /// device vault, signed for that purpose by the key that says it did.
    #[test]
    fn a_signed_request_is_one_forfeit_signed_for_it_by_its_signer() {
        let forfeit = Forfeit {
            machine: "gw01".to_owned(),
            vault: Id([7; Id::BYTES]),
        };
        let message = forfeit.message();
        assert_eq!(
            message,
            "atomos device vault forfeit\nmachine gw01\nvault 07070707070707070707070707070707\n"
        );
        assert!(matches!(Signed::read(&message), Err(Unread::Signature(_))));
        let elsewhere = Signature::made(key(), "git", message.as_bytes()).expect("signed");
        assert!(matches!(
            Signed::read(&format!("{message}{elsewhere}\n")),
            Err(Unread::Signature(_))
        ));
        let signed = forfeit.clone().signed(key()).expect("signed");
        let stranger = PrivateKey::generate().expect("a key");
        let theirs = Signature::made(&stranger, NAMESPACE, b"something else").expect("signed");
        let spliced = format!("{message}{theirs}\n");
        assert!(matches!(Signed::read(&spliced), Err(Unread::Signature(_))));
        assert_eq!(Signed::read(&signed.written()), Ok(signed.clone()));
        assert_eq!(signed.signer(), &key().public().expect("public"));
        for unread in [
            message.replacen("gw01", "gw 01", 1),
            message.replacen("gw01", "", 1),
            message.replacen("gw01", &"a".repeat(64), 1),
            message.replacen("0707", "07G7", 1),
            message.replacen("vault ", "vault  ", 1),
            format!("{message}more\n"),
        ] {
            assert!(
                Signed::read(&format!("{unread}{}\n", signed.signature)).is_err(),
                "{unread:?}"
            );
        }
        // Its armour indented, as Git indents one: a signature the armour's
        // reader reads, and still not the one form, so not the request kept.
        let indented = format!(
            "{message}{}\n",
            signed.signature.to_string().replace('\n', "\n ")
        );
        assert_eq!(
            Signed::read(&indented),
            Err(Unread::Forfeit(message.clone()))
        );
        let long = format!("{}\n", "a".repeat(super::LONGEST_SIGNED));
        assert_eq!(Signed::read(&long), Err(Unread::Long(long.len())));
        assert_eq!(
            Asked::read(&format!("give-up\n{}", signed.written())),
            Ok(Asked::GiveUp(signed))
        );
        assert_eq!(Asked::read("statement\n"), Ok(Asked::Statement));
        assert_eq!(
            Asked::read("statement"),
            Err(Unread::Unended("statement".to_owned()))
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique: boundary
    /// value analysis over what is taken off a stream: a statement's one
    /// line, a give-up to the end of its armour, a stream that ends first,
    /// and one that never ends a line. Oracle: specification -- the question
    /// is taken whole and nothing after it, and never more than
    /// [`LONGEST_REQUEST`] bytes.
    #[test]
    fn a_question_is_taken_off_a_stream_whole_and_no_further() {
        let taken = |text: &str| taken(&mut text.as_bytes()).expect("read");
        assert_eq!(taken("statement\nmore\n"), "statement\n");
        assert_eq!(taken("statement ada\nmore\n"), "statement ada\n");
        assert_eq!(taken("give-up\nabc"), "give-up\nabc");
        let signed = signed("gw01", [1; Id::BYTES]).written();
        assert_eq!(
            taken(&format!("give-up\n{signed}more")),
            format!("give-up\n{signed}")
        );
        let endless = "a".repeat(2 * LONGEST_REQUEST);
        assert_eq!(taken(&endless).len(), LONGEST_REQUEST);
        assert_eq!(taken(""), "");
    }

    /// Verifies: decision 0033 as amended 2026-12-28, REQ-VAULT-348. Technique: equivalence
    /// partitioning over the statements refused: too long, no refusal, a
    /// refusal it is not given up from, a relative path, no id, an entry's
    /// line of no kind, an entry with a space in its name. Oracle:
    /// specification -- the keyring's statement, as written.
    #[test]
    fn a_statement_is_a_refusal_it_is_given_up_from_its_id_and_its_entries() {
        let long = "a".repeat(LONGEST_STATEMENT + 1);
        assert_eq!(Statement::read(&long), Err(Unread::Long(long.len())));
        for first in [
            "",
            "not-open /var/lib/atomos-keyring/vault",
            "lost vault",
            "lost",
        ] {
            assert_eq!(
                Statement::read(first),
                Err(Unread::Line(first.to_owned())),
                "{first:?}"
            );
        }
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            Statement::read("lost /v/vault\nissued peer_a\n"),
            Err(Unread::Line("issued peer_a".to_owned()))
        );
        assert_eq!(
            Statement::read("lost /v/vault\nvault 0123\n"),
            Err(Unread::Id("0123".to_owned()))
        );
        for entry in [
            "kept ssh_host_ed25519_key",
            "issued",
            "issued peer_a peer_b",
            "made-by sshd-keygen.service",
            "made-by  ssh_host_ed25519_key",
        ] {
            assert_eq!(
                Statement::read(&format!("not-made /v/vault\nvault {id}\n{entry}\n")),
                Err(Unread::Line(entry.to_owned())),
                "{entry:?}"
            );
        }
        assert_eq!(
            Statement::read(&format!("not-made /v/vault\nvault {id}\nissued peer_a\n")),
            Ok(Statement {
                kind: Kind::NotMade,
                place: "/v/vault".into(),
                vault: Id::read(id).expect("an id"),
                given: vec![Given {
                    name: "peer_a".to_owned(),
                    anew: Anew::Issued
                }],
            })
        );
        assert_eq!(
            [Kind::Lost.word(), Kind::NotMade.word()],
            ["lost", "not-made"]
        );
    }

    /// Verifies: decision 0033 as amended 2026-12-28 and the coordinator's word of
    /// 2026-12-29, REQ-VAULT-358. Technique: equivalence partitioning over
    /// ids: one drawn, its form read back, upper case, short, long, not
    /// hexadecimal. Oracle: specification -- 32 lower-case hexadecimal
    /// digits, and two drawn are not the same.
    #[test]
    fn an_id_is_drawn_anew_and_read_only_in_its_one_form() {
        let drawn = Id::drawn().expect("drawn");
        assert_eq!(Id::read(&drawn.to_string()), Ok(drawn));
        assert_ne!(Id::drawn().expect("drawn"), drawn);
        for unread in [
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef0123456789abcde",
            "0123456789abcdef0123456789abcdef0",
            "0123456789abcdeg0123456789abcdef",
            "",
        ] {
            assert_eq!(Id::read(unread), Err(Unread::Id(unread.to_owned())));
        }
    }
}
