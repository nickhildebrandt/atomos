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
//! of their own and seal the whole journal again. The key it gives
//! verifies the journal's files here, in Rust, with no `journalctl`
//! (decision 0095): each file read as systemd's format lays it out
//! ([`Journal::read`]), every object walked as `journalctl --verify` walks
//! it, and every seal held to the HMAC-SHA-256 its epoch's key gives
//! ([`Verifier::judged`], with systemd's FSPRG ported onto OpenSSL in
//! `atomos_cryptography::fsprg`) -- which gives the file its [`Verdict`],
//! a file journald has not put away none but that it is still written.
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

mod file;
mod verification;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_cryptography::secret::{self, SecretBox};
use atomos_journal::file::State;
use zeroize::Zeroizing;

use crate::administrator::{self, PrivateKey, PublicKey};
use crate::format::Error;
use crate::project::Vault;
use verification::Epochs;

pub use file::Journal;
pub use verification::Underived;

/// How long one epoch of the sealing key lasts: journald seals what it
/// wrote in an epoch at the epoch's end, and an attacker who becomes root
/// can change undetected what was written in the epoch they arrive in.
///
/// A minute, where journald's own default is fifteen: the window an intruder
/// rewrites without trace is then a fifteenth as long -- an intrusion's first
/// minutes, from the foothold to the cleaning of the logs, are what an
/// investigation needs most. What it costs is a tag of 64 bytes for each
/// minute in which something was written, and a verification that steps
/// through more epochs: measured on this verifier at about 5 us an epoch,
/// so that ninety days of one-minute epochs take under a second
/// (docs/measurements/0098). What bounds a shorter epoch is the tags it
/// writes, not their verification. A clock that is stepped back at boot
/// within an epoch is harmless: what is written goes into the epoch that is
/// open.
pub const INTERVAL: Duration = Duration::from_mins(1);

/// The name the verification key has in its escrow.
pub const ENTRY: &str = "journal-verification-key";

/// The escrow's file, in the machine's journal directory
/// (`/var/log/journal/<machine ID>`), beside the sealing key.
pub const ESCROW: &str = "verification-key.vault";

/// The unit that presents the sealing key to journald while the machine's
/// clock is trusted (decision 0255), as systemd names it but for
/// `.service`: the unit whose sealed lines mark where a boot's sealing
/// began and ended ([`Marker`]).
pub const PRESENTING: &str = "atomos-journal-sealed";

/// The line the presenting unit says once journald has begun the file it
/// seals: on its standard output, which journald writes as the entry's
/// `MESSAGE` under the unit's name -- the first thing that file holds of
/// the unit's ([`Marker::Presented`]).
pub const PRESENTED_LINE: &str =
    "The journal's sealing key is presented: journald seals what follows (decision 0255)";

/// The line it says before it withdraws the key, sealed in the file it
/// then has journald put away ([`Marker::Withdrawn`]).
pub const WITHDRAWN_LINE: &str = "The journal's sealing key is withdrawn next: journald seals nothing after this (decision 0255)";

/// journald's sealing key, in the same directory: what `journalctl
/// --setup-keys` writes and journald reads, root's alone -- there a link to
/// the file of the same name in the dataset of its own the key is kept in.
pub const SEALING_KEY: &str = "fss";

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

/// The verification key's seed, as `journalctl --verify-key` reads it: the
/// hexadecimal digits before the `/`, the hyphens left out
/// (`journal_file_parse_verification_key`).
fn seed_of(written: &str) -> secret::Bytes {
    let digits = Zeroizing::new(
        written
            .split('/')
            .next()
            .unwrap_or_default()
            .replace('-', ""),
    );
    // `read` held every group to lower-case hexadecimal digits.
    let seed: Zeroizing<Vec<u8>> =
        Zeroizing::new(hex::decode(digits.as_bytes()).unwrap_or_default());
    secret::bytes(&seed)
}

/// What a machine's journal is verified with: the epochs of its
/// verification key, each epoch's key derived as journald derived it.
#[derive(Debug)]
pub struct Verifier {
    /// The epochs.
    epochs: Epochs,
}

impl VerificationKey {
    /// The verifier of what this key seals: its seed's master key made, at
    /// the cost of finding two primes of 768 bits once.
    ///
    /// # Errors
    ///
    /// [`Underived`], where OpenSSL refused.
    pub fn verifier(&self) -> Result<Verifier, Underived> {
        Ok(Verifier {
            epochs: Epochs::new(
                seed_of(self.written.expose_secret()),
                // `read` refused a product that overflows.
                self.start.saturating_mul(self.interval),
                self.interval,
            )?,
        })
    }
}

/// The flag of a journal file's header saying journald sealed it epoch
/// after epoch from its first entry (`HEADER_COMPATIBLE_SEALED_CONTINUOUS`,
/// systemd 255), as `journalctl --header` names it among the compatible
/// flags: a verification proves no epoch left out only of a file that
/// carries it (IACR ePrint 2023/867).
pub const CONTINUOUS: &str = "SEALED_CONTINUOUS";

/// The stream a file of a journal is the active file of, by its name: the
/// one journald writes now under the stream's own name -- `system.journal`,
/// `user-<uid>.journal` -- and never one it put away or set aside, whose
/// names carry an `@` or end in `~`. None for any other name.
///
/// The name excuses nothing from verification: every file's seals are
/// verified whatever it is called and whatever its header's state, which
/// is outside its seal. It decides only how the entries after the last
/// seal are said: of the file journald still writes, as entries its next
/// seal covers; of any other, as entries nothing proves.
#[must_use]
pub fn active_stream(file: &Path) -> Option<&str> {
    let stream = file.file_name()?.to_str()?.strip_suffix(".journal")?;
    let user = stream
        .strip_prefix("user-")
        .is_some_and(|uid| !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()));
    (stream == "system" || user).then_some(stream)
}

/// One entry's place in its journal: its sequence number and its
/// wall-clock time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// Its sequence number, counted across every file of the sequence.
    pub seqnum: u64,
    /// Its wall-clock time.
    pub realtime: SystemTime,
}

/// Entries of a file, one after another in the order of the file: the
/// first, the last and how many.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entries {
    /// The first.
    pub first: Mark,
    /// The last.
    pub last: Mark,
    /// How many.
    pub count: u64,
}

/// The entries of a file written in one boot: the boot's ID, as each entry
/// carries it (`boot_id`), and the boot's entries in the order of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootEntries {
    /// The boot's ID.
    pub boot: [u8; 16],
    /// Its entries: the first, the last and how many.
    pub entries: Entries,
}

/// Where the presenting unit said a boot's sealing began or ended, in an
/// entry a seal covers: what a file journald wrote with no seal beside a
/// boot's sealed files is held to ([`SealedSpans::unmarked`]). Every boot
/// whose key was presented has its start said in the first file journald
/// sealed for it, and, once it stops as a machine does, its end in the
/// last; a file with no seal before a span that holds no start, or after
/// one that holds no end, lies where sealed files of the boot are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Marker {
    /// The key presented: [`PRESENTED_LINE`].
    Presented,
    /// The key about to be withdrawn: [`WITHDRAWN_LINE`].
    Withdrawn,
}

impl Marker {
    /// The marker an entry is, by `payloads` -- its data objects' payloads
    /// as journald stored them, each `FIELD=value` -- where it says one of
    /// the two lines (`MESSAGE`) and journald recorded it of the presenting
    /// unit (`_SYSTEMD_UNIT`, a field journald itself writes from the
    /// sender's control group, which no process outside the unit can
    /// claim). None for any other entry, and for one whose payloads are
    /// compressed, which no marker's are: journald compresses only fields
    /// far longer.
    #[must_use]
    pub fn of<'a>(payloads: impl IntoIterator<Item = &'a [u8]>) -> Option<Self> {
        let (mut unit, mut said) = (false, None);
        for payload in payloads {
            if let Some(name) = payload.strip_prefix(b"_SYSTEMD_UNIT=") {
                unit = name.strip_suffix(b".service") == Some(PRESENTING.as_bytes());
            } else if let Some(message) = payload.strip_prefix(b"MESSAGE=") {
                said = [
                    (Self::Presented, PRESENTED_LINE),
                    (Self::Withdrawn, WITHDRAWN_LINE),
                ]
                .into_iter()
                .find(|(_, line)| message == line.as_bytes())
                .map(|(marker, _)| marker);
            }
        }
        said.filter(|_| unit)
    }
}

/// A [`Marker`] a file's seals cover: the boot it was said in, and its
/// entry's sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marked {
    /// The boot's ID.
    pub boot: [u8; 16],
    /// The entry's sequence number.
    pub seqnum: u64,
    /// What it marks.
    pub marker: Marker,
}

/// What a verification proved of a file whose every seal holds: the
/// sequence its entries are numbered in, the entries its seals cover, and
/// the entries after its last seal, which nothing proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// The ID of the sequence its entries' numbers count in
    /// (`seqnum_id`): journald numbers the entries of every file it
    /// writes in one sequence, so that the files of a journal together
    /// show where entries are missing.
    pub sequence: [u8; 16],
    /// The entries its seals cover; none where no seal covers one yet.
    pub sealed: Option<Entries>,
    /// The entries after its last seal; none where it ends in a seal. Of
    /// a file with no seal at all, every entry.
    pub unsealed: Option<Entries>,
    /// When the epoch of its last seal ended: its seals cover what was
    /// written up to then. None where it holds no seal.
    pub last_seal: Option<SystemTime>,
    /// Its entries boot by boot, sealed or not, each boot once, in the
    /// order its first entry comes in the file: what [`SealedSpans`] holds
    /// a file with no seal to.
    pub boots: Vec<BootEntries>,
    /// The presenting unit's markers among the entries its seals cover, in
    /// the order of the file: none in a file with no seal.
    pub marked: Vec<Marked>,
}

/// What one file of a journal is, as an administrator verifies it off the
/// machine (decisions 0083 and 0095).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Sealed to its last entry, and continuously from its first: nothing
    /// in it was changed after its epoch ended.
    Sealed(Proof),
    /// Put away holding no entry: sealed, and nothing in it to prove.
    Empty,
    /// The file journald still writes ([`active_stream`]), not put away,
    /// every seal holding: what its seals cover is proved, and the entries
    /// after its last seal are not yet -- journald seals them as their
    /// epoch ends, and once it puts the file away (`journalctl --rotate`
    /// on the machine).
    Active(Proof),
    /// Every seal holds, and entries follow the last one: proved up to it,
    /// and nothing proves the rest. journald leaves a file so where its
    /// final seal could not be written -- a file at its size limit, a pool
    /// at its floor of free space, a machine that stopped -- and an
    /// intruder who cut seals away leaves one the same.
    Unsealed(Proof),
    /// A file journald wrote with no seal, its structure verified: the boot
    /// before its clock was trusted, or the shutdown after its key was
    /// withdrawn -- atomos presents journald the sealing key only from
    /// `time-sync.target` until the machine stops, since systemd 257 copies
    /// the boot's entries from `/run` to the pool without seals. What it
    /// holds is proved by nothing, and the copy says whether it lies outside
    /// every sealed span ([`SealedSpans::paused`]).
    Plain(Proof),
    /// Not proved sealed, and why.
    Unverified(Unverified),
}

impl Verifier {
    /// The verdict on the journal file `bytes`, named `file`: its header
    /// read, every object walked and every seal verified -- in a file
    /// journald was still writing, without what it changes as it writes --
    /// and the file held to what proves it sealed: strict,
    /// [`Verdict::Sealed`] only for a file sealed continuously, every seal
    /// holding and no entry after its last seal. Nothing of one file's
    /// verification is kept for the next. A file with no seal whose
    /// structure verifies is [`Verdict::Plain`]: what it holds is weighed
    /// against the copy's other files ([`SealedSpans`]), not by itself.
    #[must_use]
    pub fn judged(&self, file: &Path, bytes: &[u8]) -> Verdict {
        let named = file.display().to_string();
        let journal = match Journal::read(bytes) {
            Ok(journal) => journal,
            Err(refused) => {
                return Verdict::Unverified(Unverified::Unread {
                    file: named,
                    said: refused.to_string(),
                });
            }
        };
        let proof = match verification::verified(&journal, &self.epochs) {
            Ok(proof) => proof,
            Err(broken) => {
                return Verdict::Unverified(Unverified::Failed {
                    file: named,
                    said: broken.to_string(),
                });
            }
        };
        if !journal.header().sealed() {
            return Verdict::Plain(proof);
        }
        if !journal.header().sealed_continuously() {
            return Verdict::Unverified(Unverified::Discontinuous { file: named });
        }
        let still_written =
            journal.header().state() != State::Archived && active_stream(file).is_some();
        match proof {
            _ if still_written => Verdict::Active(proof),
            Proof {
                sealed: None,
                unsealed: None,
                ..
            } => Verdict::Empty,
            Proof {
                unsealed: Some(_), ..
            } => Verdict::Unsealed(proof),
            Proof { unsealed: None, .. } => Verdict::Sealed(proof),
        }
    }
}

/// The entries of the files `proofs` prove, which no file holds: for each
/// sequence, every run of sequence numbers between the first and the last
/// any file holds that none of them does -- each the sequence, and the
/// first and last number missing. journald numbers the entries of all its
/// files in one sequence, so a file cut back, or one taken out of the
/// copy, leaves one; so does a file journald's own vacuuming deleted, which
/// the copy then lacks.
#[must_use]
pub fn gaps(proofs: &[Proof]) -> Vec<([u8; 16], u64, u64)> {
    let mut held: Vec<([u8; 16], u64, u64)> = proofs
        .iter()
        .filter_map(|proof| {
            let first = proof.sealed.or(proof.unsealed)?.first.seqnum;
            let last = proof.unsealed.or(proof.sealed)?.last.seqnum;
            Some((proof.sequence, first, last))
        })
        .collect();
    held.sort_unstable();
    let mut gaps = Vec::new();
    let mut reached: Option<([u8; 16], u64)> = None;
    for (sequence, first, last) in held {
        match reached {
            Some((same, end)) if same == sequence => {
                if first > end.saturating_add(1) {
                    gaps.push((sequence, end + 1, first - 1));
                }
                reached = Some((sequence, end.max(last)));
            }
            _ => reached = Some((sequence, last)),
        }
    }
    gaps
}

/// The sealed span of each boot of a copy of a journal: for each sequence
/// and boot, the lowest and the highest sequence number of the boot's
/// entries in the files whose seals hold -- [`Verdict::Sealed`],
/// [`Verdict::Active`] and [`Verdict::Unsealed`], their entries after the
/// last seal counted with the rest, since journald wrote those while it
/// held the key.
///
/// atomos presents journald the sealing key from the moment a boot's clock
/// is trusted until the machine stops, and at either end `journalctl
/// --rotate` begins a new file. So a boot's sealed files hold one run of
/// its numbers, and a file journald wrote with no seal
/// ([`Verdict::Plain`]) holds the boot's entries before that run -- its
/// start, before its clock was trusted -- or after it -- its shutdown,
/// after the key was withdrawn. A file with no seal whose entries of a boot
/// reach into the run was written while the boot's sealing paused:
/// journald restarted by an administrator, or the key withdrawn by an
/// intruder, which nothing in the copy tells apart ([`Self::paused`]).
///
/// A boot with no sealed entry in the copy is held as a pause wherever a
/// file with no seal holds it: nothing in the copy proves any of its
/// entries, and its sealed files taken away, with what they held written
/// again into the file at its edge, would read as nothing else. A boot
/// that stopped before its clock was trusted, or a copy taken before it
/// was, is said so too -- incomplete, never proved.
///
/// A file with no seal beside a boot's span is held to the presenting
/// unit's markers the span's seals cover ([`Self::unmarked`]): one before
/// the span stands where the boot's sealing began only where the span
/// holds the start the unit said, and one after it where it ended only
/// where the span holds the end. Without, sealed files of the boot are
/// missing on that side -- taken away, with what they held written again
/// into a file with no seal, or left out of the copy -- and the file fails.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SealedSpans {
    /// Of each sequence and boot, the lowest and the highest number of its
    /// entries in the files whose seals hold.
    spans: BTreeMap<([u8; 16], [u8; 16]), (u64, u64)>,
    /// Of each sequence and boot, the markers those files' seals cover.
    marked: BTreeMap<([u8; 16], [u8; 16]), BTreeSet<Marker>>,
}

impl SealedSpans {
    /// The sealed spans of the files `verdicts` judged, in any order, and
    /// the markers their seals cover: a verdict on a file whose seals do
    /// not all hold adds nothing, and one on a file with no seal nothing
    /// either.
    #[must_use]
    pub fn of<'a>(verdicts: impl IntoIterator<Item = &'a Verdict>) -> Self {
        let mut spans: BTreeMap<([u8; 16], [u8; 16]), (u64, u64)> = BTreeMap::new();
        let mut marked: BTreeMap<([u8; 16], [u8; 16]), BTreeSet<Marker>> = BTreeMap::new();
        for verdict in verdicts {
            let proof = match verdict {
                Verdict::Sealed(proof) | Verdict::Active(proof) | Verdict::Unsealed(proof) => proof,
                Verdict::Plain(_) | Verdict::Empty | Verdict::Unverified(_) => continue,
            };
            for held in &proof.boots {
                let (first, last) = (held.entries.first.seqnum, held.entries.last.seqnum);
                spans
                    .entry((proof.sequence, held.boot))
                    .and_modify(|(lowest, highest)| {
                        *lowest = (*lowest).min(first);
                        *highest = (*highest).max(last);
                    })
                    .or_insert((first, last));
            }
            for mark in &proof.marked {
                marked
                    .entry((proof.sequence, mark.boot))
                    .or_default()
                    .insert(mark.marker);
            }
        }
        Self { spans, marked }
    }

    /// Every boot whose entries in `plain` -- what a file journald wrote
    /// with no seal proves -- reach into the boot's sealed span: an entry
    /// inside it, or entries before and after it in one file; and every
    /// boot of it with no sealed entry in the copy at all. None where each
    /// boot's entries in the file lie wholly before its sealed span or
    /// wholly after it -- the boundaries every boot leaves.
    #[must_use]
    pub fn paused(&self, plain: &Proof) -> Vec<Pause> {
        plain
            .boots
            .iter()
            .filter_map(|held| {
                let key = (plain.sequence, held.boot);
                let sealed = match self.spans.get(&key) {
                    Some(&(lowest, highest)) => {
                        if held.entries.last.seqnum < lowest || held.entries.first.seqnum > highest
                        {
                            return None;
                        }
                        Some((lowest, highest))
                    }
                    None => None,
                };
                Some(Pause {
                    sequence: plain.sequence,
                    boot: held.boot,
                    entries: held.entries,
                    sealed,
                })
            })
            .collect()
    }

    /// Every boot whose entries in `plain` lie beside the boot's sealed
    /// span where the span holds no marker of that side: before it with
    /// no start of the boot's sealing sealed in it, or after it with no
    /// end. None where each boot's entries meet the marker of their side,
    /// reach into the span -- a pause ([`Self::paused`]) -- or the boot has
    /// no sealed entry in the copy at all.
    #[must_use]
    pub fn unmarked(&self, plain: &Proof) -> Vec<Unmarked> {
        plain
            .boots
            .iter()
            .filter_map(|held| {
                let key = (plain.sequence, held.boot);
                let &(lowest, highest) = self.spans.get(&key)?;
                let missing = if held.entries.last.seqnum < lowest {
                    Marker::Presented
                } else if held.entries.first.seqnum > highest {
                    Marker::Withdrawn
                } else {
                    return None;
                };
                let marked = self
                    .marked
                    .get(&key)
                    .is_some_and(|markers| markers.contains(&missing));
                (!marked).then_some(Unmarked {
                    sequence: plain.sequence,
                    boot: held.boot,
                    entries: held.entries,
                    sealed: (lowest, highest),
                    missing,
                })
            })
            .collect()
    }
}

/// Entries of a boot that a file journald wrote with no seal holds inside
/// the boot's sealed span, or of a boot no sealed file of the copy holds
/// ([`SealedSpans::paused`]): sealing paused while they were written, or
/// never began, or the sealed files are missing, and nothing proves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pause {
    /// The sequence their numbers count in.
    pub sequence: [u8; 16],
    /// The boot.
    pub boot: [u8; 16],
    /// The file's entries of the boot: the first, the last and how many.
    pub entries: Entries,
    /// The boot's sealed span: the lowest and the highest number of its
    /// entries in the files whose seals hold; none where no such file of
    /// the copy holds the boot.
    pub sealed: Option<(u64, u64)>,
}

/// Entries of a boot that a file journald wrote with no seal holds beside
/// the boot's sealed span, on a side the span holds no marker of
/// ([`SealedSpans::unmarked`]): the sealed files that held the start or the
/// end of the boot's sealing are missing, and the file stands where they
/// were.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unmarked {
    /// The sequence their numbers count in.
    pub sequence: [u8; 16],
    /// The boot.
    pub boot: [u8; 16],
    /// The file's entries of the boot: the first, the last and how many.
    pub entries: Entries,
    /// The boot's sealed span: the lowest and the highest number of its
    /// entries in the files whose seals hold.
    pub sealed: (u64, u64),
    /// The marker of that side the span lacks: [`Marker::Presented`] for
    /// entries before it, [`Marker::Withdrawn`] for entries after.
    pub missing: Marker,
}

/// Why a journal's verification does not prove a file sealed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unverified {
    /// It failed its verification: an object not as the format says, or a
    /// seal that does not hold -- an entry changed after it was sealed, or
    /// a file sealed with another key.
    #[error("{file} failed its verification: {said}")]
    Failed {
        /// The file.
        file: String,
        /// Where, and why: `Tag failed verification` for a seal.
        said: String,
    },
    /// It is no journal file: its header is not one journalctl reads.
    #[error("{file} is no journal file systemd 257 reads: {said}")]
    Unread {
        /// The file.
        file: String,
        /// Why.
        said: String,
    },
    /// Its seals hold, sealed to its last entry, and its header does not
    /// say it was sealed from its first: what the correction of IACR ePrint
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
}

#[cfg(test)]
mod tests {
    /// The tests' journals -- the files journald sealed for them, which
    /// `atomos_testkit::sealed` holds -- their key, and files forged from
    /// them: a field changed where the seal does not reach, or changed and
    /// sealed again with the fixtures' key, so that a check behind the seal is
    /// reached by a file whose seals hold.
    pub(in crate::sealing) mod forging {
        use std::path::Path;

        use atomos_journal::file::{Kind, at, data, entry, padded};

        use super::super::file::Journal;
        use super::super::verification::{Epochs, verified};
        use super::super::{Verdict, VerificationKey, Verifier};

        pub(in crate::sealing) use atomos_testkit::sealed::{
            ACTIVE, ARCHIVED, RESTARTED, UNSEALED, WIDE,
        };

        /// The fixtures' key.
        pub(in crate::sealing) fn key() -> VerificationKey {
            VerificationKey::read(atomos_testkit::sealed::VERIFICATION_KEY)
                .expect("the fixtures' key")
        }

        /// A verifier of the fixtures' key.
        pub(in crate::sealing) fn verifier() -> Verifier {
            key().verifier().expect("a verifier")
        }

        /// The epochs of the fixtures' key.
        pub(in crate::sealing) fn epochs() -> Epochs {
            let key = key();
            Epochs::new(
                super::super::seed_of(key.written().expose_secret()),
                key.start * key.interval,
                key.interval,
            )
            .expect("epochs")
        }

        /// When `epoch` of the fixtures' key begins, in microseconds since 1970.
        pub(in crate::sealing) fn begins(epoch: u64) -> u64 {
            let key = key();
            (key.start + epoch) * key.interval
        }

        /// The verdict on `bytes`, as an archived file of its own name.
        pub(in crate::sealing) fn judged(bytes: &[u8]) -> Verdict {
            verifier().judged(Path::new("system@forged.journal"), bytes)
        }

        /// Why `bytes` fail their verification: its words, the offset first.
        pub(in crate::sealing) fn failed(bytes: &[u8]) -> String {
            let journal = Journal::read(bytes).expect("a header that reads");
            match verified(&journal, &epochs()) {
                Ok(proof) => panic!("a forged file passed its verification: {proof:?}"),
                Err(broken) => broken.to_string(),
            }
        }

        /// Every object of `bytes` in the order of the file: where each is, and
        /// its kind.
        pub(in crate::sealing) fn objects(bytes: &[u8]) -> Vec<(u64, Kind)> {
            let journal = Journal::read(bytes).expect("a header that reads");
            let tail = journal.header().tail_object_offset();
            let mut offset = journal.header().header_size();
            let mut found = Vec::new();
            while offset <= tail {
                let object = journal.object(offset, None).expect("an object");
                found.push((offset, object.kind()));
                offset += padded(object.size());
            }
            found
        }

        /// The offsets of the objects of `kind` in `bytes`, in order.
        pub(in crate::sealing) fn of_kind(bytes: &[u8], kind: Kind) -> Vec<u64> {
            objects(bytes)
                .into_iter()
                .filter(|(_, found)| *found == kind)
                .map(|(offset, _)| offset)
                .collect()
        }

        /// The entries between the tag `number` (from one) of `bytes` and the tag
        /// before it.
        pub(in crate::sealing) fn sealed_by_tag(bytes: &[u8], number: usize) -> Vec<u64> {
            let mut tags = 0;
            let mut entries = Vec::new();
            for (offset, kind) in objects(bytes) {
                match kind {
                    Kind::Tag => {
                        tags += 1;
                        if tags == number {
                            return entries;
                        }
                        entries.clear();
                    }
                    Kind::Entry => entries.push(offset),
                    _ => {}
                }
            }
            panic!("no tag {number}");
        }

        /// The number of `length` bytes at `offset` in `bytes`.
        pub(in crate::sealing) fn number(bytes: &[u8], offset: u64, length: usize) -> u64 {
            let at = usize::try_from(offset).expect("an offset");
            let mut field = [0u8; 8];
            field[..length].copy_from_slice(&bytes[at..at + length]);
            u64::from_le_bytes(field)
        }

        /// A file forged from a fixture.
        #[derive(Debug, Clone)]
        pub(in crate::sealing) struct Forged(pub(in crate::sealing) Vec<u8>);

        impl Forged {
            /// The fixture `bytes`, as it is.
            pub(in crate::sealing) fn of(bytes: &[u8]) -> Self {
                Self(bytes.to_vec())
            }

            /// With the number of `length` bytes at `offset` set to `value`.
            pub(in crate::sealing) fn set(
                mut self,
                offset: u64,
                length: usize,
                value: u64,
            ) -> Self {
                let at = usize::try_from(offset).expect("an offset");
                self.0[at..at + length].copy_from_slice(&value.to_le_bytes()[..length]);
                self
            }

            /// With the eight bytes at `offset` set to `value`.
            pub(in crate::sealing) fn put(self, offset: u64, value: u64) -> Self {
                self.set(offset, 8, value)
            }

            /// With the byte at `offset` set to `value`.
            pub(in crate::sealing) fn byte(self, offset: u64, value: u8) -> Self {
                self.set(offset, 1, u64::from(value))
            }

            /// With the eight bytes at `offset` changed by `change`.
            pub(in crate::sealing) fn changed(
                self,
                offset: u64,
                change: impl Fn(u64) -> u64,
            ) -> Self {
                let value = change(number(&self.0, offset, 8));
                self.put(offset, value)
            }

            /// With every tag's MAC written again under the fixtures' key, over
            /// what the file holds now (`atomos_testkit::sealed::Resealer`): a
            /// change behind the seal, sealed as journald would have sealed it.
            pub(in crate::sealing) fn resealed(self) -> Self {
                let resealer =
                    atomos_testkit::sealed::Resealer::new(atomos_testkit::sealed::VERIFICATION_KEY)
                        .expect("the fixtures' key");
                Self(resealer.resealed(&self.0).expect("a file that walks"))
            }

            /// Its objects cut away: a header put away with nothing after it,
            /// every count, offset and time of an entry nought.
            pub(in crate::sealing) fn emptied(self) -> Self {
                let header =
                    usize::try_from(number(&self.0, at::HEADER_SIZE as u64, 8)).expect("a size");
                let mut bytes = self.0;
                bytes[header..].fill(0);
                let mut forged = Self(bytes);
                for field in [
                    at::TAIL_OBJECT_OFFSET,
                    at::OBJECTS,
                    at::ENTRIES,
                    at::TAIL_ENTRY_SEQNUM,
                    at::HEAD_ENTRY_SEQNUM,
                    at::ENTRY_ARRAY_OFFSET,
                    at::HEAD_ENTRY_REALTIME,
                    at::TAIL_ENTRY_REALTIME,
                    at::TAIL_ENTRY_MONOTONIC,
                    at::DATA,
                    at::FIELDS,
                    at::TAGS,
                    at::ENTRY_ARRAYS,
                    at::DATA_HASH_TABLE_OFFSET,
                    at::DATA_HASH_TABLE_SIZE,
                    at::FIELD_HASH_TABLE_OFFSET,
                    at::FIELD_HASH_TABLE_SIZE,
                    at::TAIL_ENTRY_ARRAY_OFFSET,
                    at::TAIL_ENTRY_OFFSET,
                ] {
                    forged = forged.put(field as u64, 0);
                }
                forged
                    .put(at::TAIL_ENTRY_BOOT_ID as u64, 0)
                    .put(at::TAIL_ENTRY_BOOT_ID as u64 + 8, 0)
            }

            /// Everything after its first seal cut away
            /// (`atomos_testkit::sealed::put_away_empty`): the file journald
            /// would have put away before its first entry.
            pub(in crate::sealing) fn sealed_empty(self) -> Self {
                Self(atomos_testkit::sealed::put_away_empty(&self.0))
            }
        }

        /// The data objects of `bytes` whose only entry is its last: no other
        /// entry needs their links.
        pub(in crate::sealing) fn of_the_last_entry_alone(bytes: &[u8]) -> Vec<u64> {
            let last = *of_kind(bytes, Kind::Entry).last().expect("an entry");
            of_kind(bytes, Kind::Data)
                .into_iter()
                .filter(|offset| {
                    number(bytes, offset + data::ENTRIES as u64, 8) == 1
                        && number(bytes, offset + data::ENTRY_OFFSET as u64, 8) == last
                })
                .collect()
        }

        /// The data objects the entry at `offset` of `bytes` names.
        pub(in crate::sealing) fn items(bytes: &[u8], offset: u64) -> Vec<u64> {
            let journal = Journal::read(bytes).expect("a header that reads");
            let object = journal.object(offset, Some(Kind::Entry)).expect("an entry");
            object.entry_items().collect()
        }

        /// Where the realtime of the entry at `offset` is.
        pub(in crate::sealing) fn realtime_of(offset: u64) -> u64 {
            offset + entry::REALTIME as u64
        }
    }

    use std::path::Path;
    use std::time::{Duration, SystemTime};

    use super::{
        ENTRY, Malformed, Marker, PRESENTED_LINE, PRESENTING, Pause, Refused, SealedSpans,
        Unmarked, Unverified, Verdict, VerificationKey, WITHDRAWN_LINE, active_stream, digest,
        escrowed, opened, recipients, recipients_written,
    };
    use crate::administrator::PrivateKey;
    use crate::format::Error;
    use crate::project::Vault;

    /// A key as Debian 13's journalctl printed it, with fifteen-minute
    /// epochs.
    const PRINTED: &str = "3c5e16-32ffb1-c4e329-a4c354/1e78e5-35a4e900\n";

    /// The boot every fixture's entries were written in: journald was run
    /// for them on one computer, in one boot.
    const BOOT: [u8; 16] = [
        0xc2, 0x98, 0xab, 0x76, 0x6d, 0xfb, 0x45, 0x38, 0xaa, 0xa5, 0xda, 0xf9, 0x66, 0x03, 0x2d,
        0x95,
    ];

    /// `count` entries numbered from `first`, a second apart.
    fn entries(first: u64, count: u64) -> super::Entries {
        let mark = |seqnum: u64| super::Mark {
            seqnum,
            realtime: SystemTime::UNIX_EPOCH + Duration::from_secs(seqnum),
        };
        super::Entries {
            first: mark(first),
            last: mark(first + count - 1),
            count,
        }
    }

    /// What a file of `sequence` proves whose entries are `boots` -- each
    /// a boot, its first number and how many -- one after another: of a
    /// file with seals, sealed; of one without, after its last seal.
    fn holding(sequence: u8, sealed: bool, boots: &[(u8, u64, u64)]) -> super::Proof {
        let all = boots
            .first()
            .zip(boots.last())
            .map(|((_, first, _), (_, start, length))| super::Entries {
                count: boots.iter().map(|(_, _, count)| count).sum(),
                ..entries(*first, start + length - first)
            });
        super::Proof {
            sequence: [sequence; 16],
            sealed: all.filter(|_| sealed),
            unsealed: all.filter(|_| !sealed),
            last_seal: None,
            boots: boots
                .iter()
                .map(|(boot, first, count)| super::BootEntries {
                    boot: [*boot; 16],
                    entries: entries(*first, *count),
                })
                .collect(),
            marked: Vec::new(),
        }
    }

    /// `proof` with the presenting unit's `markers` sealed in it: each a
    /// boot, its entry's number and what it marks.
    fn marking(proof: super::Proof, markers: &[(u8, u64, Marker)]) -> super::Proof {
        super::Proof {
            marked: markers
                .iter()
                .map(|&(boot, seqnum, marker)| super::Marked {
                    boot: [boot; 16],
                    seqnum,
                    marker,
                })
                .collect(),
            ..proof
        }
    }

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
                &atomos_cryptography::secret::SecretBox::new(Box::new(b"not a key".to_vec())),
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
            .put(
                ENTRY,
                &atomos_cryptography::secret::SecretBox::new(Box::new(vec![0xff, 0xfe])),
            )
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
            panic!("{}", atomos_error::said(&refused));
        };
        assert_eq!(
            (found.as_str(), said.as_str()),
            (digest(&replaced).as_str(), recorded.as_str())
        );
        let said = atomos_error::said(&refused);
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
    fn journald_s_own_files_are_judged_as_journalctl_judges_them() {
        use forging::{ARCHIVED, RESTARTED, UNSEALED, WIDE, verifier};
        let verifier = verifier();
        let judged = |name: &str, bytes: &[u8]| verifier.judged(Path::new(name), bytes);
        let Verdict::Sealed(proof) = judged("system@1.journal", ARCHIVED) else {
            panic!("a file journald put away is not sealed");
        };
        assert_eq!(proof.sealed.map(|sealed| sealed.count), Some(8));
        let said = judged("system@2.journal", RESTARTED);
        assert!(
            matches!(&said, Verdict::Unverified(Unverified::Failed { said, .. }) if said.contains("Tag failed verification")),
            "{said:?}"
        );
        // A file journald wrote with no seal: what it holds, boot by boot,
        // proved by nothing.
        let Verdict::Plain(plain) = judged("system@3.journal", UNSEALED) else {
            panic!("a file with no seal is not said as one");
        };
        assert_eq!(
            (plain.sealed, plain.last_seal),
            (None, None),
            "no seal covers any of it"
        );
        let unsealed = plain.unsealed.expect("its entries");
        assert_eq!(
            (unsealed.first.seqnum, unsealed.last.seqnum, unsealed.count),
            (8, 10, 3)
        );
        assert_eq!(
            plain.boots,
            [super::BootEntries {
                boot: BOOT,
                entries: unsealed
            }]
        );
        assert!(matches!(
            judged("system@4.journal", WIDE),
            Verdict::Sealed(_)
        ));
        let Verdict::Unverified(unread) = judged("system@6.journal", &ARCHIVED[..64]) else {
            panic!("a part of a header was read as a file");
        };
        assert_eq!(
            unread.to_string(),
            "system@6.journal is no journal file systemd 257 reads: shorter than a header (No \
             data available)"
        );
    }

    #[test]
    fn every_file_is_verified_whatever_its_name_and_its_state_say() {
        use forging::{ACTIVE, ARCHIVED, verifier};
        let verifier = verifier();
        let judged = |name: &str, bytes: &[u8]| verifier.judged(Path::new(name), bytes);
        // The file journald still writes, between two epochs: its seals
        // verified, the entry after its last said apart.
        let still = atomos_testkit::sealed::final_seal_cut(ACTIVE);
        let Verdict::Active(proof) = judged("system.journal", &still) else {
            panic!("the file journald writes is not said as one");
        };
        assert_eq!(proof.unsealed.map(|unsealed| unsealed.count), Some(1));
        // Under another name, or put away: entries nothing proves.
        assert!(matches!(
            judged("system@5.journal", &still),
            Verdict::Unsealed(_)
        ));
        let mut put_away = still.clone();
        put_away[16] = 2;
        assert!(matches!(
            judged("user-1000.journal", &put_away),
            Verdict::Unsealed(_)
        ));
        // Closed as journald closes it, every entry sealed: sealed, however
        // its state reads; and a file put away renamed as the one journald
        // writes is held to its seals all the same.
        assert!(matches!(
            judged("system@6.journal", ACTIVE),
            Verdict::Sealed(_)
        ));
        let mut doctored = ARCHIVED.to_vec();
        let second = forging::of_kind(ARCHIVED, atomos_journal::file::Kind::Entry)[1];
        doctored[usize::try_from(forging::realtime_of(second)).expect("an offset")] ^= 1;
        doctored[16] = 1;
        assert!(matches!(
            judged("user-4242.journal", &doctored),
            Verdict::Unverified(Unverified::Failed { said, .. }) if said.contains("Tag failed verification")
        ));
    }

    #[test]
    fn the_numbers_no_file_holds_are_found_in_each_sequence() {
        use super::{Entries, Mark, Proof, gaps};
        let entries = |first: u64, last: u64| {
            let mark = |seqnum| Mark {
                seqnum,
                realtime: SystemTime::UNIX_EPOCH,
            };
            Entries {
                first: mark(first),
                last: mark(last),
                count: last - first + 1,
            }
        };
        let proof =
            |sequence: u8, sealed: Option<(u64, u64)>, unsealed: Option<(u64, u64)>| Proof {
                sequence: [sequence; 16],
                sealed: sealed.map(|(first, last)| entries(first, last)),
                unsealed: unsealed.map(|(first, last)| entries(first, last)),
                last_seal: None,
                boots: Vec::new(),
                marked: Vec::new(),
            };
        assert_eq!(gaps(&[]), []);
        // Two streams numbered in one sequence, overlapping; a file cut back
        // before the next; a file of another sequence; one with no entry.
        let proofs = [
            proof(1, Some((1, 40)), None),
            proof(1, Some((30, 60)), Some((61, 64))),
            proof(1, None, Some((90, 95))),
            proof(1, Some((65, 70)), None),
            proof(2, Some((1, 5)), None),
            proof(2, Some((7, 9)), None),
            proof(3, None, None),
        ];
        assert_eq!(
            gaps(&proofs),
            [([1; 16], 71, 89), ([2; 16], 6, 6)],
            "every number between two files that no file holds, and nothing before the first"
        );
    }

    #[test]
    fn a_boot_s_sealed_span_is_what_the_files_whose_seals_hold_cover() {
        // Boot 1 of sequence 1 sealed from 10 to 40 across three files, the
        // entries after a seal counted with the rest; boot 2 in a file of
        // two boots; boot 3 only in files whose seals do not all hold, or
        // that have none.
        let spans = SealedSpans::of(&[
            Verdict::Sealed(holding(1, true, &[(1, 20, 21)])),
            Verdict::Unsealed(holding(1, false, &[(1, 10, 5)])),
            Verdict::Active(holding(1, false, &[(1, 30, 11), (2, 41, 5)])),
            Verdict::Plain(holding(1, false, &[(3, 50, 5)])),
            Verdict::Empty,
            Verdict::Unverified(Unverified::Discontinuous {
                file: "system@1.journal".to_owned(),
            }),
        ]);
        assert_eq!(spans.spans.get(&([1; 16], [1; 16])), Some(&(10, 40)));
        assert_eq!(spans.spans.get(&([1; 16], [2; 16])), Some(&(41, 45)));
        assert_eq!(spans.spans.len(), 2, "{spans:?}");
        assert_eq!(SealedSpans::of(&[] as &[Verdict]), SealedSpans::default());
    }

    #[test]
    fn a_file_with_no_seal_at_a_boot_s_edge_is_no_pause_and_one_inside_its_span_is() {
        let spans = SealedSpans::of(&[
            Verdict::Sealed(holding(1, true, &[(1, 10, 21)])),
            Verdict::Sealed(holding(2, true, &[(1, 100, 1)])),
        ]);
        let paused = |boots: &[(u8, u64, u64)]| spans.paused(&holding(1, false, boots));
        // The boot's start before its clock was trusted, its shutdown after
        // the key was withdrawn; a file of no entry.
        for edge in [&[(1, 1, 9)][..], &[(1, 31, 4)], &[]] {
            assert_eq!(paused(edge), [], "{edge:?}");
        }
        // The other sequence's numbers say nothing of this one's: boot 1
        // of sequence 2 is sealed at 100 alone.
        assert_eq!(
            spans.paused(&holding(2, false, &[(1, 12, 3)])),
            [],
            "boot 1 of sequence 2 is at its edge there"
        );
        // An entry inside, its first or last at the span's very end, or
        // entries before and after it in one file: paused, each boot apart.
        let pause = |boot: u8, first: u64, count: u64| Pause {
            sequence: [1; 16],
            boot: [boot; 16],
            entries: entries(first, count),
            sealed: Some((10, 30)),
        };
        for (first, count) in [(15, 3), (5, 6), (30, 2), (1, 40)] {
            assert_eq!(
                paused(&[(1, first, count)]),
                [pause(1, first, count)],
                "{count} entries from {first}"
            );
        }
        // Each boot of a file apart: boot 1 inside its span, boot 2 of
        // sequence 1 in no sealed file at all.
        assert_eq!(
            paused(&[(1, 12, 3), (2, 35, 3)]),
            [
                pause(1, 12, 3),
                Pause {
                    sealed: None,
                    ..pause(2, 35, 3)
                }
            ],
            "each boot apart"
        );
    }

    #[test]
    fn a_boot_no_sealed_file_of_the_copy_holds_is_a_pause_in_every_file_that_holds_it() {
        // Boot 2 in no sealed file: its sealed files taken away and what
        // they held written again into the file at its edge, or a boot whose
        // clock was never trusted -- nothing proves any of it, so every file
        // that holds it says so, with no sealed span to name. Boot 1 beside
        // it in the same file is held to its own span.
        let edge = holding(1, false, &[(1, 31, 4), (2, 35, 3)]);
        let alone = holding(1, false, &[(2, 38, 2)]);
        let spans = SealedSpans::of(&[
            Verdict::Sealed(holding(1, true, &[(1, 10, 21)])),
            Verdict::Plain(edge.clone()),
            Verdict::Plain(alone.clone()),
            Verdict::Empty,
        ]);
        let pause = |first: u64, count: u64| Pause {
            sequence: [1; 16],
            boot: [2; 16],
            entries: entries(first, count),
            sealed: None,
        };
        assert_eq!(spans.paused(&edge), [pause(35, 3)]);
        assert_eq!(spans.paused(&alone), [pause(38, 2)]);
        // With a sealed file of boot 2 in the copy, both are its edges.
        let spans = SealedSpans::of(&[
            Verdict::Sealed(holding(1, true, &[(1, 10, 21), (2, 40, 5)])),
            Verdict::Plain(edge.clone()),
        ]);
        assert_eq!(spans.paused(&edge), []);
        assert_eq!(spans.paused(&alone), []);
    }

    #[test]
    fn an_entry_is_a_marker_where_the_presenting_unit_said_one_of_its_two_lines() {
        // Decision 0255, equivalence classes of an entry's fields: the
        // unit's name as journald writes it, and each line word for word.
        let unit = format!("_SYSTEMD_UNIT={PRESENTING}.service");
        let presented = format!("MESSAGE={PRESENTED_LINE}");
        let withdrawn = format!("MESSAGE={WITHDRAWN_LINE}");
        let of = |payloads: &[&str]| Marker::of(payloads.iter().map(|payload| payload.as_bytes()));
        assert_eq!(of(&["_PID=1", &unit, &presented]), Some(Marker::Presented));
        assert_eq!(of(&[&withdrawn, &unit]), Some(Marker::Withdrawn));
        for (payloads, what) in [
            (vec![presented.as_str()], "the line said outside the unit"),
            (vec![unit.as_str()], "the unit, saying nothing"),
            (
                vec![unit.as_str(), "MESSAGE=sealing begins"],
                "the unit, saying another line",
            ),
            (
                vec![
                    "_SYSTEMD_UNIT=atomos-journal-sealed.socket",
                    presented.as_str(),
                ],
                "another unit of the name",
            ),
            (
                vec![
                    "_SYSTEMD_UNIT=xatomos-journal-sealed.service",
                    presented.as_str(),
                ],
                "another name",
            ),
            (
                vec![unit.as_str(), &format!("{presented} ")],
                "the line with more after it",
            ),
            (Vec::new(), "no field at all"),
        ] {
            assert_eq!(of(&payloads), None, "{what}");
        }
    }

    #[test]
    fn the_presenting_unit_s_sealed_lines_are_its_markers_and_the_same_words_from_others_none() {
        use atomos_testkit::sealed::{MARKED, MARKED_KEY, final_seal_cut};
        // journald's own record of the unit's two lines and of the first
        // said again outside it (make-marked-fixture.sh): two markers, in
        // the order of the file, three entries apart -- the line from
        // outside and the one after it between them.
        let verifier = VerificationKey::read(MARKED_KEY)
            .expect("the fixture's key")
            .verifier()
            .expect("its verifier");
        let Verdict::Sealed(proof) = verifier.judged(Path::new("system@1.journal"), MARKED) else {
            panic!("the fixture does not verify");
        };
        let [boot] = proof.boots.as_slice() else {
            panic!("not one boot: {:?}", proof.boots);
        };
        let [presented, withdrawn] = proof.marked.as_slice() else {
            panic!("not two markers: {:?}", proof.marked);
        };
        assert_eq!(
            (presented.marker, withdrawn.marker),
            (Marker::Presented, Marker::Withdrawn)
        );
        assert_eq!(withdrawn.seqnum, presented.seqnum + 3);
        assert_eq!((presented.boot, withdrawn.boot), (boot.boot, boot.boot));
        // Its last seal cut away: the end, said last, is no longer under a
        // seal, and marks nothing.
        let Verdict::Unsealed(cut) =
            verifier.judged(Path::new("system@1.journal"), &final_seal_cut(MARKED))
        else {
            panic!("the cut fixture is not unsealed at its end");
        };
        assert_eq!(cut.marked, [*presented]);
    }

    #[test]
    fn a_file_with_no_seal_beside_a_boot_s_span_stands_only_where_the_span_holds_its_side_s_marker()
    {
        use Marker::{Presented, Withdrawn};
        // Boot 1 sealed from 10 to 30, its start sealed at 10 and its end at
        // 30; boot 2 sealed from 40 to 50, its start alone; boot 3 from 60 to
        // 70, its markers said in sequence 2 alone.
        let spans = SealedSpans::of(&[
            Verdict::Sealed(marking(
                holding(1, true, &[(1, 10, 21)]),
                &[(1, 10, Presented), (1, 30, Withdrawn)],
            )),
            Verdict::Active(marking(
                holding(1, true, &[(2, 40, 11), (3, 60, 11)]),
                &[(2, 40, Presented)],
            )),
            Verdict::Sealed(marking(
                holding(2, true, &[(3, 1, 2)]),
                &[(3, 1, Presented), (3, 2, Withdrawn)],
            )),
        ]);
        let unmarked = |boots: &[(u8, u64, u64)]| spans.unmarked(&holding(1, false, boots));
        let missing = |boot: u8, first: u64, count: u64, sealed: (u64, u64), marker| Unmarked {
            sequence: [1; 16],
            boot: [boot; 16],
            entries: entries(first, count),
            sealed,
            missing: marker,
        };
        // Its start and its end, each beside the marker of its side; a
        // boot's start beside the next's; inside a span, a pause and not
        // this; a boot no sealed file holds; no entry.
        for marked in [
            &[(1, 1, 9)][..],
            &[(1, 31, 4), (2, 35, 3)],
            &[(1, 15, 2)],
            &[(4, 80, 2)],
            &[],
        ] {
            assert_eq!(unmarked(marked), [], "{marked:?}");
        }
        // After boot 2's span, which holds no end: unmarked; and boot 3, on
        // either side, whose markers are another sequence's.
        assert_eq!(
            unmarked(&[(2, 51, 2)]),
            [missing(2, 51, 2, (40, 50), Withdrawn)]
        );
        assert_eq!(
            unmarked(&[(3, 55, 3), (3, 71, 1)]),
            [
                missing(3, 55, 3, (60, 70), Presented),
                missing(3, 71, 1, (60, 70), Withdrawn)
            ]
        );
    }

    #[test]
    fn sealed_files_taken_away_and_written_again_with_no_seal_before_the_active_one_are_unmarked() {
        // The review's intruder (2026-12-22): root on a server deletes every
        // sealed file of the boot but the one journald writes, and puts what
        // they held, cut and numbered without a gap, into one file with no
        // seal ending just below it. The boot's start was sealed in the
        // first of the files taken away; the active one holds none.
        use Marker::{Presented, Withdrawn};
        let taken_away = marking(
            holding(1, true, &[(1, 120, 400)]),
            &[(1, 120, Presented), (1, 519, Withdrawn)],
        );
        let active = holding(1, true, &[(1, 520, 80)]);
        let filled = holding(1, false, &[(1, 1, 519)]);
        let before =
            SealedSpans::of(&[Verdict::Sealed(taken_away), Verdict::Active(active.clone())]);
        let head = holding(1, false, &[(1, 1, 119)]);
        assert_eq!(
            before.unmarked(&head),
            [],
            "the boot's own start, as written"
        );
        let after = SealedSpans::of(&[Verdict::Active(active)]);
        assert_eq!(
            after.unmarked(&filled),
            [Unmarked {
                sequence: [1; 16],
                boot: [1; 16],
                entries: entries(1, 519),
                sealed: (520, 599),
                missing: Presented,
            }]
        );
        assert_eq!(after.paused(&filled), [], "no pause: beside the span");
    }

    #[test]
    fn journald_s_file_with_no_seal_is_a_pause_only_inside_the_span_of_its_sealed_files() {
        use atomos_journal::file::{Kind, at, entry};

        use forging::{Forged, UNSEALED, WIDE, of_kind, verifier};
        let verifier = verifier();
        let judged = |name: &str, bytes: &[u8]| verifier.judged(Path::new(name), bytes);
        // The file with no seal continues the sequence the wide file was
        // sealed in, in the same boot: entries 8 to 10 after 1 to 5.
        let sealed = judged("system@1.journal", WIDE);
        let Verdict::Plain(after) = judged("system@2.journal", UNSEALED) else {
            panic!("a file with no seal is not said as one");
        };
        let spans = SealedSpans::of([&sealed]);
        assert_eq!(spans.paused(&after), []);
        // Beside the span all the same, which holds no end of the boot's
        // sealing -- journald sealed the wide file with no unit to say one:
        // unmarked.
        assert_eq!(
            spans
                .unmarked(&after)
                .iter()
                .map(|unmarked| (unmarked.missing, unmarked.sealed))
                .collect::<Vec<_>>(),
            [(Marker::Withdrawn, (1, 5))]
        );
        // The same entries numbered 2 to 4: written while the boot's seals
        // were being written, so sealing paused for them.
        let mut renumbered = Forged::of(UNSEALED)
            .put(at::HEAD_ENTRY_SEQNUM as u64, 2)
            .put(at::TAIL_ENTRY_SEQNUM as u64, 4);
        for (seqnum, offset) in (2..).zip(of_kind(UNSEALED, Kind::Entry)) {
            renumbered = renumbered.put(offset + entry::SEQNUM as u64, seqnum);
        }
        let Verdict::Plain(inside) = judged("system@3.journal", &renumbered.0) else {
            panic!("a renumbered file with no seal is not said as one");
        };
        let pauses = spans.paused(&inside);
        let [pause] = pauses.as_slice() else {
            panic!("not one pause: {pauses:?}");
        };
        assert_eq!(
            *pause,
            Pause {
                sequence: after.sequence,
                boot: BOOT,
                entries: inside.boots[0].entries,
                sealed: Some((1, 5)),
            }
        );
        assert_eq!(
            (pause.entries.first.seqnum, pause.entries.last.seqnum),
            (2, 4)
        );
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

        /// A file with no seal is paused exactly where its entries of a boot
        /// reach into the run of numbers that boot's files whose seals hold
        /// cover -- an entry inside it, or entries on both sides -- or wherever
        /// no such file holds the boot; and the runs are the same whichever
        /// order the files come in.
        #[test]
        fn a_file_with_no_seal_is_paused_exactly_where_it_reaches_into_its_boot_s_run(
            (sealed, shuffled) in proptest::strategy::Strategy::prop_flat_map(
                proptest::collection::vec((0u8..3, 0usize..3, 100u64..200, 1u64..50), 0..6),
                |sealed| {
                    (
                        proptest::strategy::Just(sealed.clone()),
                        proptest::strategy::Strategy::prop_shuffle(proptest::strategy::Just(sealed)),
                    )
                },
            ),
            plain in proptest::collection::vec((0u8..4, 1u64..300, 1u64..60), 0..6),
        ) {
            let judged = |files: &[(u8, usize, u64, u64)]| -> Vec<Verdict> {
                files
                    .iter()
                    .map(|&(boot, kind, first, count)| {
                        let proof = holding(1, kind == 0, &[(boot, first, count)]);
                        match kind {
                            0 => Verdict::Sealed(proof),
                            1 => Verdict::Active(proof),
                            _ => Verdict::Unsealed(proof),
                        }
                    })
                    .collect()
            };
            let unsealed: Vec<Verdict> = plain
                .iter()
                .map(|&(boot, first, count)| Verdict::Plain(holding(1, false, &[(boot, first, count)])))
                .collect();
            // Files with no seal add nothing to the spans.
            let spans = SealedSpans::of(judged(&sealed).iter().chain(&unsealed));
            proptest::prop_assert_eq!(
                &SealedSpans::of(unsealed.iter().rev().chain(&judged(&shuffled))),
                &spans
            );
            for &(boot, first, count) in &plain {
                let run = sealed
                    .iter()
                    .filter(|(sealed_boot, ..)| *sealed_boot == boot)
                    .map(|&(_, _, start, length)| (start, start + length - 1))
                    .reduce(|(lowest, highest), (start, end)| (lowest.min(start), highest.max(end)));
                let last = first + count - 1;
                let paused = match run {
                    Some((lowest, highest)) => first <= highest && last >= lowest,
                    None => true,
                };
                let expected: Vec<Pause> = paused
                    .then_some(Pause {
                        sequence: [1; 16],
                        boot: [boot; 16],
                        entries: entries(first, count),
                        sealed: run,
                    })
                    .into_iter()
                    .collect();
                proptest::prop_assert_eq!(
                    spans.paused(&holding(1, false, &[(boot, first, count)])),
                    expected
                );
            }
        }

        /// A file with no seal beside a boot's run is unmarked exactly where
        /// no sealed file of the boot holds the marker of its side -- the
        /// start before the run, the end after it -- and never inside the
        /// run or for a boot no sealed file holds.
        #[test]
        fn a_file_with_no_seal_beside_a_run_is_unmarked_exactly_where_its_side_s_marker_is_missing(
            sealed in proptest::collection::vec((0u8..3, 100u64..200, 1u64..50), 0..6),
            markers in proptest::collection::vec((0u8..3, proptest::bool::ANY), 0..4),
            plain in proptest::collection::vec((0u8..4, 1u64..300, 1u64..60), 0..6),
        ) {
            use Marker::{Presented, Withdrawn};
            // Each marker sealed in the first file of its boot, where one is.
            let said = |file: usize, boot: u8| -> Vec<(u8, u64, Marker)> {
                markers
                    .iter()
                    .filter(|&&(marked, _)| {
                        marked == boot
                            && sealed.iter().position(|&(of, ..)| of == marked) == Some(file)
                    })
                    .map(|&(_, presented)| (boot, 0, if presented { Presented } else { Withdrawn }))
                    .collect()
            };
            let verdicts: Vec<Verdict> = sealed
                .iter()
                .enumerate()
                .map(|(file, &(boot, start, length))| {
                    Verdict::Sealed(marking(holding(1, true, &[(boot, start, length)]), &said(file, boot)))
                })
                .collect();
            let spans = SealedSpans::of(&verdicts);
            for &(boot, first, count) in &plain {
                let run = sealed
                    .iter()
                    .filter(|(sealed_boot, ..)| *sealed_boot == boot)
                    .map(|&(_, start, length)| (start, start + length - 1))
                    .reduce(|(lowest, highest), (start, end)| (lowest.min(start), highest.max(end)));
                let last = first + count - 1;
                let has = |marker: Marker| {
                    run.is_some()
                        && markers
                            .iter()
                            .any(|&(marked, presented)| marked == boot && (presented == (marker == Presented)))
                };
                let expected: Vec<Unmarked> = run
                    .and_then(|(lowest, highest)| {
                        let missing = if last < lowest {
                            Presented
                        } else if first > highest {
                            Withdrawn
                        } else {
                            return None;
                        };
                        (!has(missing)).then_some(Unmarked {
                            sequence: [1; 16],
                            boot: [boot; 16],
                            entries: entries(first, count),
                            sealed: (lowest, highest),
                            missing,
                        })
                    })
                    .into_iter()
                    .collect();
                proptest::prop_assert_eq!(
                    spans.unmarked(&holding(1, false, &[(boot, first, count)])),
                    expected
                );
            }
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
