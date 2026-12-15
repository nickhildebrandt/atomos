// SPDX-License-Identifier: Apache-2.0

//! journald's Forward Secure Sealing (FSS), as a machine keeps its two keys
//! apart (Q-439, decision 0083): the sealing key on the machine, and the
//! verification key escrowed to the project's administrators.
//!
//! journald seals its journal with a key that changes every
//! [`INTERVAL`]: from one epoch's key the next is derived, and never the one
//! before (Marson and Poettering, "Practical Secure Logging: Seekable
//! Sequential Key Generators", ESORICS 2013). An attacker who becomes root
//! takes the key of the epoch they arrive in, and can seal what they write
//! from then on, but cannot seal again an entry of an earlier epoch they
//! changed. The **verification key** is the seed every epoch's key is
//! derived from: whoever holds it can verify the whole journal -- and seal
//! any epoch again. So it must never be where the journal is: on the
//! machine it would undo everything the sealing proves.
//!
//! `journalctl --setup-keys` makes both on the machine, at its first start,
//! writes the sealing key beside the journal and prints the verification key
//! once. That line is read here ([`VerificationKey::read`]) and escrowed
//! ([`escrowed`]): written as a project's vault of one entry,
//! [`ENTRY`], encrypted to every administrator the project admits and to its
//! recovery key -- the vault's own construction ([`crate::project`],
//! decision 0057), so that what opens the project's vault opens this, and
//! nothing on the machine does. The machine keeps the escrow beside the
//! journal, as [`ESCROW`], from where it travels with the journal: in every
//! backup of the journal's dataset, and in the evidence an incident collects
//! (roadmap M4.45). The escrow's SHA-256 ([`digest`]) leaves the machine as
//! it is written, on its console, and the verifier opens only the escrow
//! recorded so ([`opened`]): the recipients are public keys, and an
//! intruder who becomes root could otherwise write an escrow of a key pair
//! of their own and seal the whole journal again. It verifies the journal's
//! files with it ([`verification_command`]) and holds what `journalctl`
//! says to what proves each sealed ([`verified`], [`sealed_continuously`]).
//!
//! The sealing key itself never stays where a snapshot or a backup takes
//! it: the keyring moves it into a dataset of its own that nothing
//! snapshots, and leaves a link where journald reads it.
//!
//! ```text
//!   machine (root)                              administrators
//!   journalctl --setup-keys
//!     |-- sealing key  -> /var/log/journal/<id>/fss
//!     |                     '-> moved to /var/lib/atomos-journal-sealing/fss,
//!     |                         a link left: never snapshotted, never backed up
//!     '-- verification key --pipe--> atomos-keyring escrow
//!                                     |  encrypted to each, then wiped
//!                                     |-> SHA-256 on the console --> recorded
//!                                     '-> <id>/verification-key.vault --> held to it,
//!                                                                        opened, verified
//! ```

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, SystemTime};

use secrecy::{ExposeSecret as _, SecretBox};

use crate::administrator::{self, PrivateKey, PublicKey};
use crate::format::Error;
use crate::project::Vault;

/// How long one epoch of the sealing key lasts: journald seals what it
/// wrote in an epoch at the epoch's end, and an attacker who becomes root
/// can change undetected what was written in the epoch they arrive in.
///
/// A minute, where journald's own default is fifteen: the window an intruder
/// rewrites without trace is then a fifteenth as long -- an intrusion's first
/// minutes, from the foothold to the cleaning of the logs, are what an
/// investigation needs most. What it costs is a tag of 64 bytes for each
/// minute in which something was written, and a verification that steps
/// through more epochs: measured on Debian 13's systemd 257, under a
/// millisecond each, so that ninety days of a busy journal verify in about
/// two minutes. Shorter than a minute would put verification out of reach
/// for a year's journal, and a clock that is stepped back at boot within an
/// epoch is harmless: what is written goes into the epoch that is open.
pub const INTERVAL: Duration = Duration::from_mins(1);

/// The name the verification key has in its escrow.
pub const ENTRY: &str = "journal-verification-key";

/// The escrow's file, in the machine's journal directory
/// (`/var/log/journal/<machine ID>`), beside the sealing key.
pub const ESCROW: &str = "verification-key.vault";

/// journald's sealing key, in the same directory: what `journalctl
/// --setup-keys` writes and journald reads, root's alone -- there a link to
/// the file of the same name in the dataset of its own the key is kept in.
pub const SEALING_KEY: &str = "fss";

/// The flag of a journal file's header saying journald sealed it epoch
/// after epoch from its first entry (`HEADER_COMPATIBLE_SEALED_CONTINUOUS`,
/// systemd 255): `journalctl` applies the correction of IACR ePrint
/// 2023/867 only to a file that carries it, and `--header` names it among
/// the compatible flags.
pub const CONTINUOUS: &str = "SEALED_CONTINUOUS";

/// How many bytes of seed a verification key carries: systemd's
/// `FSPRG_RECOMMENDED_SEEDLEN`, 96 bits.
const SEED: usize = 12;

/// How many bytes of the seed `journalctl` writes between two hyphens.
const GROUP: usize = 3;

/// The verification key of a machine's journal, as `journalctl
/// --setup-keys` prints it: the seed in hexadecimal, three bytes a group,
/// then `/`, the first epoch and the epoch's length in microseconds, both in
/// hexadecimal -- `3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900`.
///
/// Held as the secret it is: never printed, wiped when it goes.
pub struct VerificationKey {
    /// The key as `journalctl` reads it back with `--verify-key`.
    written: SecretBox<str>,
    /// The epoch the key starts at, counted from 1970 in epochs.
    start: u64,
    /// How long an epoch is, in microseconds.
    interval: u64,
}

impl std::fmt::Debug for VerificationKey {
    /// The epochs, and never the seed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerificationKey")
            .field("start", &self.start)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// Why a text is not a verification key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("this is not a verification key as journalctl --setup-keys prints one: {why}")]
pub struct Malformed {
    /// What about it.
    pub why: &'static str,
}

impl VerificationKey {
    /// The line `journalctl --setup-keys` prints, its line break after it
    /// or not -- exactly as it prints it, lower case, and nothing else.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying which part is not as `journalctl` writes it.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let refuse = |why| Err(Malformed { why });
        let line = text.strip_suffix('\n').unwrap_or(text);
        let Some((seed, epochs)) = line.split_once('/') else {
            return refuse("there is no `/` between the seed and its epochs");
        };
        let groups: Vec<&str> = seed.split('-').collect();
        if groups.len() != SEED / GROUP
            || !groups
                .iter()
                .all(|group| group.len() == 2 * GROUP && is_lower_hex(group))
        {
            return refuse("the seed is not four groups of six lower-case hexadecimal digits");
        }
        let Some((start, interval)) = epochs.split_once('-') else {
            return refuse("there is no `-` between the first epoch and the epoch's length");
        };
        let (Some(start), Some(interval)) = (hexadecimal(start), hexadecimal(interval)) else {
            return refuse("an epoch is not a lower-case hexadecimal number of 64 bits");
        };
        if interval == 0 {
            return refuse("an epoch's length is nought");
        }
        if start.checked_mul(interval).is_none() {
            return refuse("the first epoch lies beyond what 64 bits of microseconds count");
        }
        Ok(Self {
            written: SecretBox::new(line.into()),
            start,
            interval,
        })
    }

    /// How long one epoch lasts.
    #[must_use]
    pub fn interval(&self) -> Duration {
        Duration::from_micros(self.interval)
    }

    /// When the first epoch began: nothing written before it is sealed.
    #[must_use]
    pub fn sealed_from(&self) -> SystemTime {
        // `read` refused a product that overflows.
        SystemTime::UNIX_EPOCH + Duration::from_micros(self.start.saturating_mul(self.interval))
    }

    /// The key as `journalctl --verify-key` takes it.
    #[must_use]
    pub fn written(&self) -> &SecretBox<str> {
        &self.written
    }
}

/// Whether `text` is lower-case hexadecimal digits and nothing else.
fn is_lower_hex(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A lower-case hexadecimal number of one to sixteen digits.
fn hexadecimal(text: &str) -> Option<u64> {
    (1..=16).contains(&text.len()).then_some(())?;
    is_lower_hex(text).then_some(())?;
    u64::from_str_radix(text, 16).ok()
}

/// `key`, escrowed to `recipients`: a project's vault of the one entry
/// [`ENTRY`], encrypted to each, as it is written down.
///
/// # Errors
///
/// [`Error::Unusable`] for no recipient -- an escrow nobody can open -- or a
/// machine that cannot produce randomness.
pub fn escrowed(recipients: &[PublicKey], key: &VerificationKey) -> Result<String, Error> {
    let mut vault = Vault::create(recipients)?;
    let secret = SecretBox::new(Box::new(key.written.expose_secret().as_bytes().to_vec()));
    vault.put_generated(ENTRY, &secret)?;
    vault.written()
}

/// The SHA-256 of an escrow as it is written, as a fingerprint says one:
/// `SHA256:` and its base64, unpadded. What the machine says on its console
/// as it writes the escrow, and what [`opened`] holds an escrow to.
#[must_use]
pub fn digest(written: &str) -> String {
    let encoded = atomos_cryptography::base64::encode(&atomos_cryptography::digest::sha256(
        written.as_bytes(),
    ));
    format!("SHA256:{}", encoded.trim_end_matches('='))
}

/// Why an escrow was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// It is not the escrow whose SHA-256 was recorded as the machine wrote
    /// it.
    #[error(
        "this is not the escrow the machine wrote at its first start: its SHA-256 is {found}, \
         and {recorded} was recorded then. Whoever is root on the machine can write an escrow \
         of a key pair of their own and seal the whole journal again with it, so nothing in \
         this one is used"
    )]
    Replaced {
        /// The SHA-256 of the escrow at hand.
        found: String,
        /// The one recorded.
        recorded: String,
    },
    /// It is, and did not open.
    #[error(transparent)]
    Vault(#[from] Error),
}

/// The verification key out of an escrow, with `holder`'s key -- an
/// administrator's, or the recovery key's -- where the escrow is the one
/// whose SHA-256 ([`digest`]) was `recorded` as the machine wrote it.
///
/// # Errors
///
/// [`Refused::Replaced`] for another escrow, before anything in it is
/// read; and what [`Vault::open`] says -- [`Error::Recipient`] where it is
/// not encrypted to `holder`, [`Error::Unsealed`] where a line was changed
/// -- [`Error::Missing`] for an escrow without the key, and
/// [`Error::Damaged`] for one whose key is not a verification key.
pub fn opened(
    written: &str,
    recorded: &str,
    holder: &PrivateKey,
) -> Result<VerificationKey, Refused> {
    let found = digest(written);
    if found != recorded {
        return Err(Refused::Replaced {
            found,
            recorded: recorded.to_owned(),
        });
    }
    let secret = Vault::open(written, holder)?.get(ENTRY)?;
    std::str::from_utf8(secret.expose_secret())
        .ok()
        .and_then(|text| VerificationKey::read(text).ok())
        .ok_or_else(|| {
            Refused::Vault(Error::Damaged {
                what: format!("the entry {ENTRY:?} is not a verification key"),
            })
        })
}

/// The keys a machine escrows to, one OpenSSH line each, as the build
/// writes them into its image ([`recipients_written`]): a blank line, and
/// one that starts with `#` -- the build's word on whose file it is -- are
/// nothing.
///
/// # Errors
///
/// [`administrator::Error::Key`] for a line that is no administrator's key.
pub fn recipients(written: &str) -> Result<Vec<PublicKey>, administrator::Error> {
    written
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(PublicKey::read)
        .collect()
}

/// `keys`, one OpenSSH line each: what [`recipients`] reads.
#[must_use]
pub fn recipients_written(keys: &[PublicKey]) -> String {
    keys.iter().fold(String::new(), |mut written, key| {
        written.push_str(&key.to_string());
        written.push('\n');
        written
    })
}

/// The command that verifies `files` with `key`: `journalctl --verify`,
/// every file named. A file of another machine's key, or one changed after
/// it was sealed, fails it -- but it passes a file that carries no seal at
/// all, and one whose last entries came after its last seal. What it says
/// is held to [`verified`], and each file's header to
/// [`sealed_continuously`].
///
/// What runs it is a machine that is not the one whose journal it is: the
/// key on the machine would let an intruder there seal again whatever they
/// changed. The key is an argument, as `journalctl` takes nothing else:
/// whoever lists the processes of the machine that runs it sees it, so it
/// runs where nobody else does.
#[must_use]
pub fn verification_command(key: &VerificationKey, files: &[&Path]) -> Vec<OsString> {
    let mut command: Vec<OsString> = vec![
        "journalctl".into(),
        "--verify".into(),
        format!("--verify-key={}", key.written.expose_secret()).into(),
    ];
    for file in files {
        let mut argument = OsString::from("--file=");
        argument.push(file.as_os_str());
        command.push(argument);
    }
    command
}

/// The command that prints the header of `file`, whose flags
/// [`sealed_continuously`] reads: `journalctl --header`.
#[must_use]
pub fn header_command(file: &Path) -> Vec<OsString> {
    let mut argument = OsString::from("--file=");
    argument.push(file.as_os_str());
    vec!["journalctl".into(), "--header".into(), argument]
}

/// Whether the header [`header_command`] printed says the file was sealed
/// continuously ([`CONTINUOUS`]): a word of its compatible flags.
#[must_use]
pub fn sealed_continuously(header: &str) -> bool {
    header.lines().any(|line| {
        line.strip_prefix("Compatible flags:")
            .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == CONTINUOUS))
    })
}

/// Why a journal's verification does not prove a file sealed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unverified {
    /// `journalctl` failed it: an entry changed after it was sealed, or a
    /// file sealed with another key.
    #[error("{file} failed its verification: {said}")]
    Failed {
        /// The file.
        file: String,
        /// What `journalctl` said of it.
        said: String,
    },
    /// `journalctl` said nothing of it.
    #[error("{file} was not verified: journalctl said nothing of it")]
    Unanswered {
        /// The file.
        file: String,
    },
    /// It passed with no seal to verify: a file written again without one
    /// passes as well as the file it replaced.
    #[error("{file} carries no seal, and journalctl passes a file that was never sealed")]
    NotSealed {
        /// The file.
        file: String,
    },
    /// Its last entries came after its last seal, and nothing proves them
    /// unchanged.
    #[error("{file} holds entries after its last seal, which nothing proves unchanged: {said}")]
    Unsealed {
        /// The file.
        file: String,
        /// What `journalctl` said of them.
        said: String,
    },
}

/// What `journalctl --verify` with the key said of `files` -- its standard
/// output and error together -- held to what proves each sealed: a line
/// `PASS: <file>`, and after it `=> Validated from <first> to <last>, final
/// 0 entries not sealed.` -- or, for a file with no entries at all, `=> No
/// sealing yet, no entries in file.` `journalctl` passes a file that carries
/// no seal with no such line, and says of one whose last entries came after
/// its last seal how long they span.
///
/// # Errors
///
/// [`Unverified`], for the first file in `files` that is not proved sealed.
pub fn verified(said: &str, files: &[&Path]) -> Result<(), Unverified> {
    let lines: Vec<&str> = said.lines().map(str::trim_end).collect();
    for file in files {
        let file = file.display().to_string();
        let named = |word: &str| {
            lines.iter().position(|line| {
                line.strip_prefix(word)
                    .and_then(|rest| rest.strip_prefix(file.as_str()))
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(" ("))
            })
        };
        if let Some(at) = named("FAIL: ") {
            return Err(Unverified::Failed {
                file,
                said: lines[at].to_owned(),
            });
        }
        let Some(at) = named("PASS: ") else {
            return Err(Unverified::Unanswered { file });
        };
        match lines.get(at + 1).and_then(|next| next.strip_prefix("=> ")) {
            Some("No sealing yet, no entries in file.") => {}
            Some(validated)
                if validated.starts_with("Validated from ")
                    && validated.ends_with(", final 0 entries not sealed.") => {}
            Some(other) => {
                return Err(Unverified::Unsealed {
                    file,
                    said: other.to_owned(),
                });
            }
            None => return Err(Unverified::NotSealed { file }),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use secrecy::ExposeSecret as _;

    use super::{
        ENTRY, Malformed, Refused, Unverified, VerificationKey, digest, escrowed, header_command,
        opened, recipients, recipients_written, sealed_continuously, verification_command,
        verified,
    };
    use crate::administrator::PrivateKey;
    use crate::format::Error;
    use crate::project::Vault;

    /// A key as Debian 13's journalctl printed it, with fifteen-minute
    /// epochs.
    const PRINTED: &str = "3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900\n";

    #[test]
    fn a_key_is_read_as_journalctl_prints_it_and_says_its_epochs() {
        let key = VerificationKey::read(PRINTED).expect("a key");
        assert_eq!(key.interval(), Duration::from_mins(15));
        assert_eq!(
            key.sealed_from(),
            SystemTime::UNIX_EPOCH + Duration::from_mins(0x001e_78e5 * 15)
        );
        assert_eq!(
            key.written().expose_secret(),
            PRINTED.trim_end(),
            "the line, without its break, as --verify-key takes it"
        );
        // And the same without the line break.
        assert!(VerificationKey::read(PRINTED.trim_end()).is_ok());
    }

    #[test]
    fn a_key_never_shows_its_seed_in_debug() {
        let shown = format!("{:?}", VerificationKey::read(PRINTED).expect("a key"));
        assert!(!shown.contains("3c5e16"), "{shown}");
        assert!(shown.contains("start: 1997029"), "{shown}");
    }

    #[test]
    fn every_way_a_text_is_no_key_is_said() {
        for (text, why) in [
            ("3c5e16-32ffb1-c4e329-a4c354", "no `/`"),
            ("3c5e16-32ffb1-c4e329/1e78e5-35a4e900", "four groups"),
            ("3c5e16-32ffb1-c4e329-a4c3/1e78e5-35a4e900", "four groups"),
            ("3C5E16-32ffb1-c4e329-a4c354/1e78e5-35a4e900", "four groups"),
            ("3c5e16-32ffb1-c4e329-a4c354/1e78e5", "no `-`"),
            ("3c5e16-32ffb1-c4e329-a4c354/-35a4e900", "not a lower-case"),
            ("3c5e16-32ffb1-c4e329-a4c354/1e78e5-", "not a lower-case"),
            (
                "3c5e16-32ffb1-c4e329-a4c354/1E78e5-35a4e900",
                "not a lower-case",
            ),
            (
                "3c5e16-32ffb1-c4e329-a4c354/1e78e5-10000000000000000",
                "not a lower-case",
            ),
            ("3c5e16-32ffb1-c4e329-a4c354/1e78e5-0", "nought"),
            (
                "3c5e16-32ffb1-c4e329-a4c354/ffffffffffff-ffffffff",
                "beyond what 64 bits",
            ),
            (
                "3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900\n\n",
                "not a lower-case",
            ),
        ] {
            let Err(Malformed { why: said }) = VerificationKey::read(text) else {
                panic!("{text:?} was read as a key");
            };
            assert!(said.contains(why), "{text:?}: {said}");
        }
    }

    #[test]
    fn an_escrow_opens_with_each_recipient_s_key_and_with_no_other() {
        let administrator = PrivateKey::generate().expect("a key");
        let recovery = PrivateKey::generate().expect("a key");
        let stranger = PrivateKey::generate().expect("a key");
        let key = VerificationKey::read(PRINTED).expect("a key");
        let escrow = escrowed(
            &[
                administrator.public().expect("public"),
                recovery.public().expect("public"),
            ],
            &key,
        )
        .expect("escrowed");
        // A project's vault, of the one entry, that atomos made.
        let vault = Vault::open(&escrow, &administrator).expect("opens");
        assert_eq!(vault.names().collect::<Vec<_>>(), [ENTRY]);
        assert!(vault.is_generated(ENTRY));
        let recorded = digest(&escrow);
        for holder in [&administrator, &recovery] {
            let back = opened(&escrow, &recorded, holder).expect("opened");
            assert_eq!(
                back.written().expose_secret(),
                key.written().expose_secret()
            );
        }
        assert!(matches!(
            opened(&escrow, &recorded, &stranger),
            Err(Refused::Vault(Error::Recipient { .. }))
        ));
        // Nobody to escrow to is refused: an escrow nobody opens.
        assert!(matches!(escrowed(&[], &key), Err(Error::Unusable { .. })));
    }

    #[test]
    fn an_escrow_changed_or_without_a_key_does_not_open_as_one() {
        let administrator = PrivateKey::generate().expect("a key");
        let public = administrator.public().expect("public");
        let key = VerificationKey::read(PRINTED).expect("a key");
        let escrow = escrowed(std::slice::from_ref(&public), &key).expect("escrowed");
        let changed = escrow.replacen("sealed ", "sealed A", 1);
        assert!(matches!(
            opened(&changed, &digest(&changed), &administrator),
            Err(Refused::Vault(_))
        ));

        let mut other = Vault::create(std::slice::from_ref(&public)).expect("a vault");
        let written = other.written().expect("written");
        assert!(matches!(
            opened(&written, &digest(&written), &administrator),
            Err(Refused::Vault(Error::Missing { .. }))
        ));
        other
            .put(
                ENTRY,
                &secrecy::SecretBox::new(Box::new(b"not a key".to_vec())),
            )
            .expect("put");
        let written = other.written().expect("written");
        let Err(Refused::Vault(Error::Damaged { what })) =
            opened(&written, &digest(&written), &administrator)
        else {
            panic!("an entry that is no key opened as one");
        };
        assert!(what.contains("not a verification key"), "{what}");
        other
            .put(ENTRY, &secrecy::SecretBox::new(Box::new(vec![0xff, 0xfe])))
            .expect("put");
        let written = other.written().expect("written");
        assert!(matches!(
            opened(&written, &digest(&written), &administrator),
            Err(Refused::Vault(Error::Damaged { .. }))
        ));
    }

    #[test]
    fn an_escrow_other_than_the_one_recorded_is_refused_before_it_is_opened() {
        let administrator = PrivateKey::generate().expect("a key");
        let public = administrator.public().expect("public");
        let key = VerificationKey::read(PRINTED).expect("a key");
        let recorded = digest(&escrowed(std::slice::from_ref(&public), &key).expect("escrowed"));
        // An intruder's: a key pair of their own, escrowed to the same
        // public keys, opens -- and is not the one recorded.
        let intruder =
            VerificationKey::read("000000-000000-000000-000001/1e78e5-35a4e900").expect("a key");
        let replaced = escrowed(std::slice::from_ref(&public), &intruder).expect("escrowed");
        assert!(opened(&replaced, &digest(&replaced), &administrator).is_ok());
        let Err(refused) = opened(&replaced, &recorded, &administrator) else {
            panic!("an escrow other than the one recorded opened");
        };
        let Refused::Replaced {
            found,
            recorded: said,
        } = &refused
        else {
            panic!("{}", atomos_journal::said(&refused));
        };
        assert_eq!(
            (found.as_str(), said.as_str()),
            (digest(&replaced).as_str(), recorded.as_str())
        );
        let said = atomos_journal::said(&refused);
        assert!(said.contains("not the escrow the machine wrote"), "{said}");
    }

    #[test]
    fn a_digest_is_said_as_a_fingerprint_says_one() {
        // SHA-256 of the empty text, base64 without its padding.
        assert_eq!(
            digest(""),
            "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn a_header_is_held_to_its_continuous_seal() {
        assert_eq!(
            header_command(Path::new("/evidence/system.journal")),
            ["journalctl", "--header", "--file=/evidence/system.journal"]
                .map(std::ffi::OsString::from)
        );
        let header = |flags: &str| {
            format!(
                "File path: /x\nIncompatible flags: COMPRESSED-ZSTD KEYED-HASH COMPACT\nCompatible flags: {flags}\nState: ARCHIVED\n"
            )
        };
        assert!(sealed_continuously(&header(
            "SEALED SEALED_CONTINUOUS TAIL_ENTRY_BOOT_ID"
        )));
        assert!(sealed_continuously(&header("SEALED_CONTINUOUS")));
        // Sealed, but not continuously; not sealed; the word elsewhere.
        assert!(!sealed_continuously(&header("SEALED TAIL_ENTRY_BOOT_ID")));
        assert!(!sealed_continuously(&header("")));
        assert!(!sealed_continuously(
            "Incompatible flags: SEALED_CONTINUOUS\n"
        ));
        assert!(!sealed_continuously(&header("SEALED_CONTINUOUSLY")));
    }

    #[test]
    fn a_verification_proves_a_file_sealed_only_to_its_last_entry() {
        let files = [Path::new("/e/a.journal"), Path::new("/e/b.journal")];
        let sealed = |file: &str| {
            format!(
                "PASS: {file}\n=> Validated from Mon 2026-12-14 10:00:00 UTC to Mon 2026-12-14 \
                 10:05:00 UTC, final 0 entries not sealed.\n"
            )
        };
        let both = format!("{}{}", sealed("/e/a.journal"), sealed("/e/b.journal"));
        assert_eq!(verified(&both, &files), Ok(()));
        // A file with no entries has nothing to seal.
        let empty = format!(
            "{}PASS: /e/b.journal\n=> No sealing yet, no entries in file.\n",
            sealed("/e/a.journal")
        );
        assert_eq!(verified(&empty, &files), Ok(()));

        let first = sealed("/e/a.journal");
        for (said, refused) in [
            (
                format!("{first}FAIL: /e/b.journal (Bad message)\n"),
                Unverified::Failed {
                    file: "/e/b.journal".to_owned(),
                    said: "FAIL: /e/b.journal (Bad message)".to_owned(),
                },
            ),
            (
                first.clone(),
                Unverified::Unanswered {
                    file: "/e/b.journal".to_owned(),
                },
            ),
            // Passed with no seal at all: rewritten and exported unsealed.
            (
                format!("{first}PASS: /e/b.journal\n"),
                Unverified::NotSealed {
                    file: "/e/b.journal".to_owned(),
                },
            ),
            (
                format!("{first}PASS: /e/b.journal\nPASS: /e/c.journal\n"),
                Unverified::NotSealed {
                    file: "/e/b.journal".to_owned(),
                },
            ),
            (
                format!(
                    "{first}PASS: /e/b.journal\n=> Validated from x to y, final 1min 3.5s \
                     entries not sealed.\n"
                ),
                Unverified::Unsealed {
                    file: "/e/b.journal".to_owned(),
                    said: "Validated from x to y, final 1min 3.5s entries not sealed.".to_owned(),
                },
            ),
            (
                format!(
                    "{first}PASS: /e/b.journal\n=> No sealing yet, 4s of entries not sealed.\n"
                ),
                Unverified::Unsealed {
                    file: "/e/b.journal".to_owned(),
                    said: "No sealing yet, 4s of entries not sealed.".to_owned(),
                },
            ),
            // A file whose name begins with another's is not that file.
            (
                format!("{first}PASS: /e/b.journal~\n=> No sealing yet, no entries in file.\n"),
                Unverified::Unanswered {
                    file: "/e/b.journal".to_owned(),
                },
            ),
        ] {
            assert_eq!(verified(&said, &files), Err(refused.clone()), "{said}");
            let said = atomos_journal::said(&refused);
            assert!(said.contains("/e/b.journal"), "{said}");
        }
    }

    #[test]
    fn the_recipients_are_read_back_as_the_build_writes_them() {
        let keys = [
            PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
            PrivateKey::generate()
                .expect("a key")
                .public()
                .expect("public"),
        ];
        let written = recipients_written(&keys);
        assert_eq!(written.lines().count(), 2);
        assert!(written.starts_with("ssh-ed25519 "), "{written}");
        assert_eq!(recipients(&written).expect("read"), keys);
        // A blank line and a comment are nothing; a line that is no key
        // refuses the file.
        assert_eq!(
            recipients(&format!("# Written by atomos.\n\n{written}  \n")).expect("read"),
            keys
        );
        assert!(recipients("ssh-rsa AAAA\n").is_err());
    }

    #[test]
    fn the_verification_command_names_the_key_and_every_file() {
        let key = VerificationKey::read(PRINTED).expect("a key");
        let command = verification_command(
            &key,
            &[
                Path::new("/evidence/system.journal"),
                Path::new("/evidence/system@1.journal"),
            ],
        );
        assert_eq!(
            command,
            [
                "journalctl",
                "--verify",
                "--verify-key=3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900",
                "--file=/evidence/system.journal",
                "--file=/evidence/system@1.journal",
            ]
            .map(std::ffi::OsString::from)
        );
    }

    proptest::proptest! {
        /// Every key journalctl could print -- any seed, a first epoch and a
        /// length each of 32 bits, whose product a 64-bit count of
        /// microseconds always holds -- is read back as it was printed, its
        /// epochs as they were.
        #[test]
        fn every_key_journalctl_prints_is_read_back(
            seed in proptest::array::uniform12(proptest::num::u8::ANY),
            interval in 1u64..=u64::from(u32::MAX),
            start in 0u64..=u64::from(u32::MAX),
        ) {
            let groups: Vec<String> = seed.chunks(3).map(hex::encode).collect();
            let printed = format!("{}/{start:x}-{interval:x}\n", groups.join("-"));
            let key = VerificationKey::read(&printed).expect("read back");
            proptest::prop_assert_eq!(key.written().expose_secret(), printed.trim_end());
            proptest::prop_assert_eq!(key.interval(), Duration::from_micros(interval));
        }

        /// Whatever comes through the pipe is read as a key or refused, and
        /// never more than it says.
        #[test]
        fn any_written_key_is_read_or_refused_by_its_shape(text in "[0-9a-fA-F/\\-\n]{0,64}") {
            if let Ok(key) = VerificationKey::read(&text) {
                proptest::prop_assert_eq!(key.written().expose_secret(), text.trim_end_matches('\n'));
            }
        }
    }
}
