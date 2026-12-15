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
//! says to what proves each sealed ([`verified`], [`sealed_continuously`]):
//! [`judged`] asks both of one file, wherever its caller runs `journalctl`
//! -- `atomos journal verify` in a tools root of its own -- and gives the
//! file its [`Verdict`], a file journald has not put away
//! ([`archived`]) none but that it is still written.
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

use std::path::Path;
use std::time::{Duration, SystemTime};

use secrecy::zeroize::Zeroizing;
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

/// A command of `journalctl`'s: its words, and the verification key where
/// it takes one -- held as the secret it is until the command is started
/// ([`Invocation::exposed`]), never printed ([`std::fmt::Debug`] withholds
/// it).
pub struct Invocation<'k> {
    /// Its words, the key's an empty one in its place.
    words: Vec<String>,
    /// Where the key goes among them, and the key.
    key: Option<(usize, &'k SecretBox<str>)>,
}

impl Invocation<'_> {
    /// Its words as the program is started with them, the key among them:
    /// wiped when they go.
    #[must_use]
    pub fn exposed(&self) -> Zeroizing<Vec<String>> {
        let mut words = Zeroizing::new(self.words.clone());
        if let Some((at, key)) = self.key {
            words[at] = format!("--verify-key={}", key.expose_secret());
        }
        words
    }

    /// Its words, the key withheld: what may be shown.
    #[must_use]
    pub fn shown(&self) -> Vec<String> {
        let mut words = self.words.clone();
        if let Some((at, _)) = self.key {
            "--verify-key=<withheld>".clone_into(&mut words[at]);
        }
        words
    }
}

impl std::fmt::Debug for Invocation<'_> {
    /// Its words, and never the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_list().entries(self.shown()).finish()
    }
}

/// `--file=<file>`, as `journalctl` takes a file: its name read as UTF-8,
/// which every name journald gives a file is.
fn file_word(file: &Path) -> String {
    format!("--file={}", file.to_string_lossy())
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
/// changed. The key is an argument of `journalctl`'s, as it takes nothing
/// else (systemd 257): whoever lists the processes of the computer that
/// runs it, while it runs, sees it -- a single-user computer, or one whose
/// `/proc` is mounted `hidepid=invisible`, closes that (decision 0093).
#[must_use]
pub fn verification_command<'k>(key: &'k VerificationKey, files: &[&Path]) -> Invocation<'k> {
    let mut words = vec![JOURNALCTL.to_owned(), "--verify".to_owned(), String::new()];
    words.extend(files.iter().map(|file| file_word(file)));
    Invocation {
        words,
        key: Some((2, key.written())),
    }
}

/// The environment [`verification_command`] and [`header_command`] are run
/// in, and nothing else: the C locale, whose words [`verified`] reads, and
/// times in UTC, whoever runs them where.
pub const ENVIRONMENT: [(&str, &str); 2] = [("LC_ALL", "C"), ("TZ", "UTC")];

/// The program both are, by its path: never one a `PATH` finds.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";

/// The command that prints the header of `file`, whose flags
/// [`sealed_continuously`] reads: `journalctl --header`.
#[must_use]
pub fn header_command(file: &Path) -> Invocation<'static> {
    Invocation {
        words: vec![
            JOURNALCTL.to_owned(),
            "--header".to_owned(),
            file_word(file),
        ],
        key: None,
    }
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

/// The state a header says of a file journald put away
/// (`STATE_ARCHIVED`): it writes nothing more to it, and sealed it as it
/// closed it.
pub const ARCHIVED: &str = "ARCHIVED";

/// Whether the header [`header_command`] printed says the file was put
/// away ([`ARCHIVED`]): `State: ARCHIVED`. A file journald still writes says
/// `ONLINE`, and one it closed without putting it away -- the file it wrote
/// last, as it stopped -- `OFFLINE`.
#[must_use]
pub fn archived(header: &str) -> bool {
    state(header) == Some(ARCHIVED)
}

/// The state a header says of its file: `ARCHIVED`, `ONLINE`, `OFFLINE`.
fn state(header: &str) -> Option<&str> {
    header
        .lines()
        .find_map(|line| line.strip_prefix("State:").map(str::trim))
}

/// The stream a file of a journal is the active file of, by its name: the
/// one journald writes now under the stream's own name -- `system.journal`,
/// `user-<uid>.journal` -- and never one it put away or set aside, whose
/// names carry an `@` or end in `~`. None for any other name.
///
/// A file's state is in its header, outside its seal: whoever was root on
/// the machine can set any file's state, and only the name journald gives
/// a file it still writes excuses a file from verification. One directory
/// holds one file of a name, so a stream has one active file at most.
#[must_use]
pub fn active_stream(file: &Path) -> Option<&str> {
    let stream = file.file_name()?.to_str()?.strip_suffix(".journal")?;
    let user = stream
        .strip_prefix("user-")
        .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()));
    (stream == "system" || user).then_some(stream)
}

/// What a header says of the time its file spans: its first entry's and
/// its last entry's wall-clock time, as `journalctl` prints them in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Span {
    /// Its first entry's.
    pub from: Option<String>,
    /// Its last entry's.
    pub to: Option<String>,
}

impl Span {
    /// The span `header` says: `Head realtime timestamp:` and `Tail
    /// realtime timestamp:`, without the hexadecimal count after each.
    #[must_use]
    pub fn of(header: &str) -> Self {
        let said = |label: &str| {
            header.lines().find_map(|line| {
                let time = line.strip_prefix(label)?.trim();
                let time = time
                    .rsplit_once(" (")
                    .filter(|(_, count)| count.ends_with(')'))
                    .map_or(time, |(time, _)| time);
                (!time.is_empty()).then(|| time.to_owned())
            })
        };
        Self {
            from: said("Head realtime timestamp:"),
            to: said("Tail realtime timestamp:"),
        }
    }
}

impl std::fmt::Display for Span {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let unsaid = "a time its header does not say";
        write!(
            formatter,
            "from {} to {}",
            self.from.as_deref().unwrap_or(unsaid),
            self.to.as_deref().unwrap_or(unsaid)
        )
    }
}

/// What `journalctl` answered a command: everything it said, standard
/// output and error together and in order -- it says each verdict on its
/// standard error -- and whether it exited with success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// What it said.
    pub said: String,
    /// Whether it exited with success.
    pub succeeded: bool,
}

/// What one file of a journal is, as an administrator verifies it off the
/// machine (decision 0083).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Sealed to its last entry, and continuously from its first: nothing
    /// in it was changed after its epoch ended.
    Sealed,
    /// Put away holding no entry: sealed, and nothing in it to prove.
    Empty,
    /// The active file of its stream ([`active_stream`]), not put away:
    /// journald still writes it, or wrote it last before it stopped. Its
    /// last epoch is sealed only once journald puts it away -- `journalctl
    /// --rotate` on the machine -- and a copy taken while it writes can
    /// catch a tag and the entries beside it out of step, which `journalctl`
    /// takes for a change that was never made. Not verified, which is said
    /// with the time it spans; verified once it is rotated and copied
    /// again.
    Active(Span),
    /// Not proved sealed, and why.
    Unverified(Unverified),
}

/// The verdict on `file`: its header asked first, and a file that is not
/// [`archived`] -- or that `journalctl` cannot read as a journal -- judged
/// by that alone; then its verification with `key`, held to [`verdict`].
/// `asked` runs a command [`header_command`] or [`verification_command`]
/// makes, wherever the caller runs it, and answers what it said.
///
/// # Errors
///
/// What `asked` fails with: a command that could not be run at all.
pub fn judged<Unasked>(
    key: &VerificationKey,
    file: &Path,
    mut asked: impl FnMut(&Invocation<'_>) -> Result<Answer, Unasked>,
) -> Result<Verdict, Unasked> {
    let header = asked(&header_command(file))?;
    if let Some(early) = unverifiable(file, &header) {
        return Ok(early);
    }
    let verification = asked(&verification_command(key, &[file]))?;
    Ok(verdict(file, &header, &verification))
}

/// The verdict a header alone gives `file`: one `journalctl` cannot read,
/// and one not [`archived`] -- active where its name is its stream's
/// ([`active_stream`]), and else failed, whatever state its header says.
/// None for one to verify.
fn unverifiable(file: &Path, header: &Answer) -> Option<Verdict> {
    if !header.succeeded {
        return Some(Verdict::Unverified(Unverified::Unread {
            file: file.display().to_string(),
            said: last_words(&header.said),
        }));
    }
    if archived(&header.said) {
        return None;
    }
    Some(match active_stream(file) {
        Some(_) => Verdict::Active(Span::of(&header.said)),
        None => Verdict::Unverified(Unverified::NotArchived {
            file: file.display().to_string(),
            state: state(&header.said).unwrap_or("none").to_owned(),
        }),
    })
}

/// The verdict on `file` from what `journalctl` said: its `header`, and its
/// `verification` with the key -- strict: [`Verdict::Sealed`] only for an
/// archived file [`verified`] proves sealed to its last entry, whose header
/// says it was sealed continuously ([`sealed_continuously`]), and which
/// `journalctl` passed with success.
#[must_use]
pub fn verdict(file: &Path, header: &Answer, verification: &Answer) -> Verdict {
    if let Some(early) = unverifiable(file, header) {
        return early;
    }
    let named = file.display().to_string();
    let lines = said_lines(&verification.said);
    let proof = match proved(&lines, file) {
        Ok(proof) => proof,
        Err(unverified) => return Verdict::Unverified(unverified),
    };
    if !verification.succeeded {
        return Verdict::Unverified(Unverified::Failed {
            file: named,
            said: last_words(&verification.said),
        });
    }
    if !sealed_continuously(&header.said) {
        return Verdict::Unverified(Unverified::Discontinuous { file: named });
    }
    match proof {
        Proof::Entries => Verdict::Sealed,
        Proof::NoEntries => Verdict::Empty,
    }
}

/// The last line `said` holds that is not blank: what a program that
/// failed said last.
fn last_words(said: &str) -> String {
    said.lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .unwrap_or("nothing")
        .to_owned()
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
        /// What `journalctl` said of it: why, where it said so before its
        /// verdict -- `Tag failed verification` -- and the verdict.
        said: String,
    },
    /// `journalctl` could not read its header: no journal file, or one cut
    /// short.
    #[error("{file} is no journal file journalctl reads: {said}")]
    Unread {
        /// The file.
        file: String,
        /// What `journalctl` said last.
        said: String,
    },
    /// It passed, sealed to its last entry, and its header does not say it
    /// was sealed from its first: what the correction of IACR ePrint
    /// 2023/867 verifies is only verified for a file that says so.
    #[error(
        "{file} is sealed, but its header does not say it was sealed continuously from its \
         first entry ({CONTINUOUS}), which a verification needs to prove that no epoch was left \
         out"
    )]
    Discontinuous {
        /// The file.
        file: String,
    },
    /// It is not put away, and its name is not the active file's of a
    /// stream: whoever was root on the machine can set the state of a file
    /// journald put away, outside its seal, to have it pass unverified.
    #[error(
        "{file} is not put away (its header says {state}) and is not the file journald writes \
         now, whose name is its stream's own: a file's state is outside its seal, and a file \
         put away that says otherwise is not taken on its word"
    )]
    NotArchived {
        /// The file.
        file: String,
        /// The state its header says.
        state: String,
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

/// How the lines `journalctl --verify` says a file's verdict in start: what
/// it says of the next file comes after them.
const VERDICTS: [&str; 3] = ["PASS: ", "FAIL: ", "=> "];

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
    let lines = said_lines(said);
    files
        .iter()
        .try_for_each(|file| proved(&lines, file).map(|_| ()))
}

/// What `journalctl --verify` proved of a file it passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proof {
    /// Every entry sealed: `final 0 entries not sealed`.
    Entries,
    /// No entry to seal: `No sealing yet, no entries in file.`
    NoEntries,
}

/// What `journalctl` said, a line each, without what ends each line.
fn said_lines(said: &str) -> Vec<&str> {
    said.lines().map(str::trim_end).collect()
}

/// What `lines` -- what `journalctl --verify` said -- prove of `file`, as
/// [`verified`] holds it.
///
/// # Errors
///
/// [`Unverified`], where they do not prove it sealed.
fn proved(lines: &[&str], file: &Path) -> Result<Proof, Unverified> {
    let file = file.display().to_string();
    let named = |word: &str| {
        lines.iter().position(|line| {
            line.strip_prefix(word)
                .and_then(|rest| rest.strip_prefix(file.as_str()))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(" ("))
        })
    };
    if let Some(at) = named("FAIL: ") {
        // Why, as said since the verdict on the file before it.
        let since = lines[..at]
            .iter()
            .rposition(|line| VERDICTS.iter().any(|start| line.starts_with(start)))
            .map_or(0, |before| before + 1);
        let said: Vec<&str> = lines[since..=at]
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty())
            .collect();
        return Err(Unverified::Failed {
            file,
            said: said.join("; "),
        });
    }
    let Some(at) = named("PASS: ") else {
        return Err(Unverified::Unanswered { file });
    };
    match lines.get(at + 1).and_then(|next| next.strip_prefix("=> ")) {
        Some("No sealing yet, no entries in file.") => Ok(Proof::NoEntries),
        Some(validated)
            if validated.starts_with("Validated from ")
                && validated.ends_with(", final 0 entries not sealed.") =>
        {
            Ok(Proof::Entries)
        }
        Some(other) => Err(Unverified::Unsealed {
            file,
            said: other.to_owned(),
        }),
        None => Err(Unverified::NotSealed { file }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use secrecy::ExposeSecret as _;

    use super::{
        Answer, ENTRY, Invocation, Malformed, Refused, Span, Unverified, Verdict, VerificationKey,
        active_stream, archived, digest, escrowed, header_command, judged, opened, recipients,
        recipients_written, sealed_continuously, verdict, verification_command, verified,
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
            *header_command(Path::new("/evidence/system.journal")).exposed(),
            [
                "/usr/bin/journalctl",
                "--header",
                "--file=/evidence/system.journal"
            ]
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
    fn the_verification_command_names_the_key_only_as_it_is_started() {
        let key = VerificationKey::read(PRINTED).expect("a key");
        let command = verification_command(
            &key,
            &[
                Path::new("/evidence/system.journal"),
                Path::new("/evidence/system@1.journal"),
            ],
        );
        assert_eq!(
            *command.exposed(),
            [
                "/usr/bin/journalctl",
                "--verify",
                "--verify-key=3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900",
                "--file=/evidence/system.journal",
                "--file=/evidence/system@1.journal",
            ]
        );
        // What may be shown withholds it, and so does a debug print.
        let shown = command.shown();
        assert_eq!(shown[2], "--verify-key=<withheld>");
        let printed = format!("{command:?}");
        assert!(
            !printed.contains("3c5e16") && printed.contains("<withheld>"),
            "{printed}"
        );
        // A header asks no key: nothing to withhold.
        let header = header_command(Path::new("/evidence/system.journal"));
        assert_eq!(*header.exposed(), header.shown());
    }

    #[test]
    fn only_the_name_journald_writes_a_stream_under_is_an_active_file() {
        for (name, stream) in [
            ("/e/system.journal", Some("system")),
            ("/e/user-1000.journal", Some("user-1000")),
            ("user-0.journal", Some("user-0")),
            // Put away, set aside, or no stream's name at all.
            ("/e/system@0001-0002-0003.journal", None),
            ("/e/system.journal~", None),
            ("/e/system@0001-0002.journal~", None),
            ("/e/user-.journal", None),
            ("/e/user-10x.journal", None),
            ("/e/archived.journal", None),
            ("/e/system", None),
            ("/", None),
        ] {
            assert_eq!(active_stream(Path::new(name)), stream, "{name}");
        }
    }

    #[test]
    fn a_header_says_the_span_of_its_file_without_its_counts() {
        let header = "State: ONLINE\nHead realtime timestamp: Tue 2026-12-15 18:41:47 UTC \
                      (662b082c30873)\nTail realtime timestamp: Tue 2026-12-15 18:41:49 UTC \
                      (662b082e1ad15)\n";
        let span = Span::of(header);
        assert_eq!(
            span.to_string(),
            "from Tue 2026-12-15 18:41:47 UTC to Tue 2026-12-15 18:41:49 UTC"
        );
        // A time without its count, and one not said at all.
        let span = Span::of("Head realtime timestamp: then\nTail realtime timestamp:  \n");
        assert_eq!(
            span,
            Span {
                from: Some("then".to_owned()),
                to: None
            }
        );
        assert_eq!(
            span.to_string(),
            "from then to a time its header does not say"
        );
    }

    /// A header as `journalctl --header` prints one, in `state`, with the
    /// compatible flags `flags`.
    fn header(state: &str, flags: &str) -> String {
        format!(
            "File path: /e/a.journal\nState: {state}\nCompatible flags: {flags}\nIncompatible \
             flags: COMPRESSED-ZSTD KEYED-HASH COMPACT\n"
        )
    }

    /// What `journalctl` answered: `said`, and whether it succeeded.
    fn answer(said: &str, succeeded: bool) -> Answer {
        Answer {
            said: said.to_owned(),
            succeeded,
        }
    }

    /// What `journalctl --verify` says of `file` sealed to its last entry.
    fn sealed(file: &str) -> String {
        format!(
            "PASS: {file}\n=> Validated from Mon 2026-12-14 10:00:00 UTC to Mon 2026-12-14 \
             10:05:00 UTC, final 0 entries not sealed.\n"
        )
    }

    #[test]
    fn a_header_says_whether_journald_put_the_file_away() {
        assert!(archived(&header("ARCHIVED", "SEALED")));
        assert!(archived("State:   ARCHIVED  \n"));
        for state in ["ONLINE", "OFFLINE", "ARCHIVEDX", ""] {
            assert!(!archived(&header(state, "SEALED")), "{state}");
        }
        // The word elsewhere is no state.
        assert!(!archived("Compatible flags: ARCHIVED\n"));
    }

    #[test]
    fn a_file_not_put_away_is_excused_only_under_its_streams_name_and_an_empty_one_is_said() {
        let file = Path::new("/e/a.journal");
        let continuous = header("ARCHIVED", "SEALED SEALED_CONTINUOUS");
        let passed = answer(&sealed("/e/a.journal"), true);
        // Still written, or written last, under its stream's own name: no
        // verdict on its seal at all, and the time it spans said. Under any
        // other name, the state is no excuse: failed, whatever it says.
        for state in ["ONLINE", "OFFLINE", "ARCHIVEDX"] {
            let said = answer(
                &format!(
                    "{}Head realtime timestamp: then (1)\n",
                    header(state, "SEALED SEALED_CONTINUOUS")
                ),
                true,
            );
            assert_eq!(
                verdict(Path::new("/e/system.journal"), &said, &passed),
                Verdict::Active(Span {
                    from: Some("then".to_owned()),
                    to: None
                }),
                "{state}"
            );
            let failed = verdict(Path::new("/e/system@1-2-3.journal"), &said, &passed);
            assert_eq!(
                failed,
                Verdict::Unverified(Unverified::NotArchived {
                    file: "/e/system@1-2-3.journal".to_owned(),
                    state: state.to_owned()
                }),
                "{state}"
            );
            let Verdict::Unverified(failed) = failed else {
                panic!("not failed")
            };
            assert!(
                atomos_journal::said(&failed).contains(&format!("its header says {state}")),
                "{}",
                atomos_journal::said(&failed)
            );
        }
        // A header that says no state at all.
        assert_eq!(
            verdict(
                file,
                &answer("Compatible flags: SEALED_CONTINUOUS\n", true),
                &passed
            ),
            Verdict::Unverified(Unverified::NotArchived {
                file: "/e/a.journal".to_owned(),
                state: "none".to_owned()
            })
        );
        // Put away with no entry: sealed, and said as empty.
        assert_eq!(
            verdict(
                file,
                &answer(&continuous, true),
                &answer(
                    "PASS: /e/a.journal\n=> No sealing yet, no entries in file.\n",
                    true
                )
            ),
            Verdict::Empty
        );
    }

    #[test]
    fn only_an_archived_file_sealed_continuously_to_its_last_entry_is_sealed() {
        let file = Path::new("/e/a.journal");
        let continuous = header("ARCHIVED", "SEALED SEALED_CONTINUOUS");
        let passed = answer(&sealed("/e/a.journal"), true);
        assert_eq!(
            verdict(file, &answer(&continuous, true), &passed),
            Verdict::Sealed
        );
        // A header journalctl could not read: its last words.
        assert_eq!(
            verdict(
                file,
                &answer("Failed to open /e/a.journal: Bad message\n\n", false),
                &passed
            ),
            Verdict::Unverified(Unverified::Unread {
                file: "/e/a.journal".to_owned(),
                said: "Failed to open /e/a.journal: Bad message".to_owned(),
            })
        );
        assert_eq!(
            verdict(file, &answer("", false), &passed),
            Verdict::Unverified(Unverified::Unread {
                file: "/e/a.journal".to_owned(),
                said: "nothing".to_owned(),
            })
        );
        // Sealed, but not from its first entry.
        let discontinuous = verdict(file, &answer(&header("ARCHIVED", "SEALED"), true), &passed);
        assert_eq!(
            discontinuous,
            Verdict::Unverified(Unverified::Discontinuous {
                file: "/e/a.journal".to_owned()
            })
        );
        let Verdict::Unverified(discontinuous) = discontinuous else {
            panic!("sealed")
        };
        assert!(
            atomos_journal::said(&discontinuous).contains("SEALED_CONTINUOUS"),
            "{}",
            atomos_journal::said(&discontinuous)
        );
        // Passed, and failed by its exit: never sealed.
        assert_eq!(
            verdict(
                file,
                &answer(&continuous, true),
                &answer(
                    &format!("{}Failed to verify.\n", sealed("/e/a.journal")),
                    false
                )
            ),
            Verdict::Unverified(Unverified::Failed {
                file: "/e/a.journal".to_owned(),
                said: "Failed to verify.".to_owned(),
            })
        );
        // Failed: why, and the verdict.
        let failed = "000b118: Tag failed verification\nFile corruption detected at \
                      /e/a.journal:45336 (of 524288 bytes, 8%).\nFAIL: /e/a.journal (Bad message)\n";
        assert_eq!(
            verdict(file, &answer(&continuous, true), &answer(failed, false)),
            Verdict::Unverified(Unverified::Failed {
                file: "/e/a.journal".to_owned(),
                said: "000b118: Tag failed verification; File corruption detected at \
                       /e/a.journal:45336 (of 524288 bytes, 8%).; FAIL: /e/a.journal (Bad \
                       message)"
                    .to_owned(),
            })
        );
    }

    #[test]
    fn a_file_is_judged_by_its_header_first_and_verified_only_where_archived() {
        let key = VerificationKey::read(PRINTED).expect("a key");
        let file = Path::new("/run/atomos-verify/system.journal");
        // What each command was answered, by its second word.
        let answering = |state: &'static str, said: String| {
            move |command: &Invocation<'_>| -> Result<Answer, String> {
                match command.exposed()[1].as_str() {
                    "--header" => Ok(answer(&header(state, "SEALED_CONTINUOUS"), true)),
                    "--verify" => Ok(answer(&said, true)),
                    other => Err(format!("asked {other:?}")),
                }
            }
        };
        let passed = sealed("/run/atomos-verify/system.journal");
        assert_eq!(
            judged(&key, file, answering("ARCHIVED", passed.clone())),
            Ok(Verdict::Sealed)
        );
        // Not archived: never verified -- the answer to that would fail it.
        let mut asked = Vec::new();
        let verdict = judged(&key, file, |command: &Invocation<'_>| {
            asked.push(command.shown()[1].clone());
            answering("ONLINE", String::new())(command)
        });
        assert_eq!(verdict, Ok(Verdict::Active(Span::default())));
        assert_eq!(asked, ["--header"]);
        // What could not be asked is the caller's failure, as it came.
        assert_eq!(
            judged(&key, file, |_: &Invocation<'_>| Err::<Answer, _>(
                "no sandbox"
            )),
            Err("no sandbox")
        );
        let mut first = true;
        assert_eq!(
            judged(&key, file, |command: &Invocation<'_>| {
                if std::mem::take(&mut first) {
                    answering("ARCHIVED", String::new())(command)
                } else {
                    Err("gone".to_owned())
                }
            }),
            Err("gone".to_owned())
        );
    }

    /// Whatever journalctl is made to say -- by a file whoever was root on
    /// the machine wrote -- a file is sealed only where its header says it
    /// was put away and sealed continuously, and its verification passed
    /// it, sealed to its last entry, with success. Drawn from the words
    /// journalctl says and from noise alike, so that a real share of cases
    /// is sealed and the property is put to the test: counted, and held to
    /// at least one case in twenty.
    #[test]
    fn nothing_said_makes_a_file_sealed_that_is_not() {
        use proptest::prelude::{Strategy as _, prop_oneof};

        // A header: a state and compatible flags -- each the words
        // journalctl says or noise -- and noise, in any order.
        let noise = || "[ -~]{0,20}\n";
        let header = (
            prop_oneof![
                3 => proptest::strategy::Just("State: ARCHIVED\n".to_owned()),
                1 => proptest::strategy::Just("State: ONLINE\n".to_owned()),
                1 => proptest::strategy::Just("State: OFFLINE\n".to_owned()),
                1 => "State: [A-Z]{0,9}\n",
            ],
            prop_oneof![
                3 => proptest::strategy::Just("Compatible flags: SEALED SEALED_CONTINUOUS\n".to_owned()),
                1 => proptest::strategy::Just("Compatible flags: SEALED\n".to_owned()),
                1 => "Compatible flags: [A-Z_ ]{0,30}\n",
            ],
            proptest::collection::vec(noise(), 0..3),
        )
            .prop_flat_map(|(state, flags, mut lines)| {
                lines.extend([state, flags]);
                proptest::strategy::Just(lines).prop_shuffle()
            })
            .prop_map(|lines| lines.concat());
        // What the verification said: what journalctl says of a file, and
        // noise.
        let said_line = prop_oneof![
            3 => proptest::strategy::Just(
                "PASS: /f\n=> Validated from x to y, final 0 entries not sealed.\n".to_owned()
            ),
            1 => proptest::sample::select(vec![
                "PASS: /f\n=> No sealing yet, no entries in file.\n".to_owned(),
                "PASS: /f\n".to_owned(),
                "FAIL: /f\n".to_owned(),
                "PASS: /f\n=> Validated from x to y, final 4s entries not sealed.\n".to_owned(),
                "000b118: Tag failed verification\n".to_owned(),
            ]),
            1 => "(=> [ -~]{0,50}|[ -~]{0,20})\n",
        ];
        let strategy = (
            header,
            proptest::collection::vec(said_line, 0..4).prop_map(|lines| lines.concat()),
            (proptest::bool::weighted(0.9), proptest::bool::weighted(0.9)),
        );
        // A count of its own: the share of cases that come out sealed is
        // asserted, and a tier's few cases would make that share chance.
        let mut config = proptest::test_runner::Config::with_cases(1024);
        config.failure_persistence = None;
        let sealed = std::cell::Cell::new(0_u32);
        proptest::test_runner::TestRunner::new(config.clone())
            .run(&strategy, |(header, said, (read, succeeded))| {
                let file = Path::new("/f");
                let judged = verdict(file, &answer(&header, read), &answer(&said, succeeded));
                if matches!(judged, Verdict::Sealed | Verdict::Empty) {
                    sealed.set(sealed.get() + 1);
                    proptest::prop_assert!(read && succeeded && archived(&header));
                    proptest::prop_assert!(sealed_continuously(&header));
                    proptest::prop_assert_eq!(verified(&said, &[file]), Ok(()));
                    proptest::prop_assert!(!said.contains("FAIL: /f\n"));
                    let proof = if judged == Verdict::Sealed {
                        "PASS: /f\n=> Validated from x to y, final 0 entries not sealed.\n"
                    } else {
                        "PASS: /f\n=> No sealing yet, no entries in file.\n"
                    };
                    proptest::prop_assert!(said.contains(proof), "{}", said);
                }
                Ok(())
            })
            .unwrap_or_else(|failure| panic!("{}", atomos_journal::said(&failure)));
        assert!(
            sealed.get() * 20 >= config.cases,
            "only {} of {} cases were sealed: the property was hardly put to the test",
            sealed.get(),
            config.cases
        );
    }

    proptest::proptest! {
        /// What journalctl says of a file -- sealed, failed with its reasons,
        /// passed with entries after its last seal or with no seal at all,
        /// or nothing -- among what it says of other files before and after
        /// it, with any state and flags in its header and either exit, is
        /// judged as each part alone decides: sealed only where every one
        /// says so.
        #[test]
        fn a_verdict_is_what_the_header_and_the_verification_say_together(
            outcome in 0_usize..6,
            name in proptest::sample::select(vec![
                "system.journal",
                "user-1000.journal",
                "system@0001-0002-0003.journal",
                "user-1000@0001-0002-0003.journal~",
            ]),
            state in proptest::sample::select(vec!["ARCHIVED", "ONLINE", "OFFLINE"]),
            continuous in proptest::bool::ANY,
            (read, succeeded) in (proptest::bool::ANY, proptest::bool::ANY),
            before in proptest::collection::vec("[a-z]{1,8}", 0..3),
            after in proptest::collection::vec("[a-z]{1,8}", 0..3),
            reason in "[a-z]{1,8}( [a-z]{1,8}){0,3}",
        ) {
            let file = format!("/run/atomos-verify/{name}");
            let file = file.as_str();
            let said: String = before
                .iter()
                .map(|other| sealed(&format!("/run/atomos-verify/{other}")))
                .chain([match outcome {
                    0 => sealed(file),
                    1 => format!("0001: {reason}\nFAIL: {file} (Bad message)\n"),
                    2 => format!("PASS: {file}\n=> Validated from x to y, final 4s entries not sealed.\n"),
                    3 => format!("PASS: {file}\n"),
                    4 => String::new(),
                    _ => format!("PASS: {file}\n=> No sealing yet, no entries in file.\n"),
                }])
                .chain(after.iter().map(|other| format!("FAIL: /run/atomos-verify/{other}~ (Bad message)\n")))
                .collect();
            let flags = if continuous { "SEALED SEALED_CONTINUOUS" } else { "SEALED" };
            let header = answer(&header(state, flags), read);
            let judged = verdict(Path::new(file), &header, &answer(&said, succeeded));
            let named = file.to_owned();
            let expected = if !read {
                Verdict::Unverified(Unverified::Unread { file: named, said: "Incompatible flags: COMPRESSED-ZSTD KEYED-HASH COMPACT".to_owned() })
            } else if state != "ARCHIVED" && !name.contains(['@', '~']) {
                Verdict::Active(Span::default())
            } else if state != "ARCHIVED" {
                Verdict::Unverified(Unverified::NotArchived { file: named, state: state.to_owned() })
            } else {
                match outcome {
                    1 => Verdict::Unverified(Unverified::Failed {
                        file: named,
                        said: format!("0001: {reason}; FAIL: {file} (Bad message)"),
                    }),
                    2 => Verdict::Unverified(Unverified::Unsealed {
                        file: named,
                        said: "Validated from x to y, final 4s entries not sealed.".to_owned(),
                    }),
                    3 => Verdict::Unverified(Unverified::NotSealed { file: named }),
                    4 => Verdict::Unverified(Unverified::Unanswered { file: named }),
                    // What it said last: of the last file after it, or the
                    // line that proves it sealed.
                    _ if !succeeded => Verdict::Unverified(Unverified::Failed {
                        file: named,
                        said: after.last().map_or_else(
                            || said.lines().last().unwrap_or_default().to_owned(),
                            |other| format!("FAIL: /run/atomos-verify/{other}~ (Bad message)"),
                        ),
                    }),
                    _ if !continuous => Verdict::Unverified(Unverified::Discontinuous { file: named }),
                    0 => Verdict::Sealed,
                    _ => Verdict::Empty,
                }
            };
            proptest::prop_assert_eq!(judged, expected, "{}", said);
        }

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
