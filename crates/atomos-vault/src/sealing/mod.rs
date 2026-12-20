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

use std::path::Path;
use std::time::{Duration, SystemTime};

use atomos_cryptography::secret;
use atomos_journal::file::State;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret as _, SecretBox};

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

/// What a verification proved of a file whose every seal holds: the
/// sequence its entries are numbered in, the entries its seals cover, and
/// the entries after its last seal, which nothing proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proof {
    /// The ID of the sequence its entries' numbers count in
    /// (`seqnum_id`): journald numbers the entries of every file it
    /// writes in one sequence, so that the files of a journal together
    /// show where entries are missing.
    pub sequence: [u8; 16],
    /// The entries its seals cover; none where no seal covers one yet.
    pub sealed: Option<Entries>,
    /// The entries after its last seal; none where it ends in a seal.
    pub unsealed: Option<Entries>,
    /// When the epoch of its last seal ended: its seals cover what was
    /// written up to then. None where it holds no seal.
    pub last_seal: Option<SystemTime>,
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
    /// verification is kept for the next.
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
            return Verdict::Unverified(Unverified::NotSealed { file: named });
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
    /// It carries no seal at all: a file written again without one would
    /// be as good as the file it replaced.
    #[error("{file} carries no seal, and a file that was never sealed proves nothing")]
    NotSealed {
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
                super::super::seed_of(secrecy::ExposeSecret::expose_secret(key.written())),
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

    use secrecy::ExposeSecret as _;

    use super::{
        ENTRY, Malformed, Refused, Unverified, Verdict, VerificationKey, active_stream, digest,
        escrowed, opened, recipients, recipients_written,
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
        assert_eq!(
            judged("system@3.journal", UNSEALED),
            Verdict::Unverified(Unverified::NotSealed {
                file: "system@3.journal".to_owned()
            })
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
