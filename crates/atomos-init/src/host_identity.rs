// SPDX-License-Identifier: Apache-2.0

//! The machine's SSH identity as a start finds it, where its TPM keeps the
//! host key (decision 0065): served, or kept on the ESP and not opened at
//! this start -- one finding, with the cause the machine can read, the kept
//! key's public half and the next step its cause names (roadmap M4.276) --
//! or gone from the ESP, the other finding ([`Missing`]). A machine's
//! identity never changes by itself: a key that does not open is never
//! replaced by a start, and a key gone is never made anew but at the
//! installation's first start (`atomos_init_interface::sealed_key::Kept::mark`); each is said,
//! and the machine offers no SSH.
//!
//! **The record beside the sealed key** ([`RECORD`]). A sealed key says
//! nothing of itself until it opens: its public half, and the state it was
//! sealed in, are not in the credential `systemd-creds` writes. So the one
//! process that puts a sealed key on the ESP (`crate::sealing`) writes a
//! record of it beside it first: the public half, PCR 7 as it was, and the
//! TPM's storage root key as `systemd-tpm2-setup` left its public area.
//! It is no secret and no proof: the ESP is not signed, and a record
//! written there by another hand says what that hand wrote. It informs the
//! finding of a key that did not open -- its public half, which a person
//! compares with the one `atomos ssh admit` was given, and which of the
//! states it was sealed in has changed -- and decides nothing: whether the
//! key opens is the TPM's alone. No fingerprint is worked out here: PID 1
//! and the sealing link no cryptography library (decision 0039), and the
//! public half is what a client is shown and what `ssh-keygen -l` takes.
//!
//! **The cause** ([`Cause`]), read from what the kernel and systemd show,
//! in this order, the first that holds: no TPM; the sealed key refused by
//! PID 1 -- damaged, or sealed otherwise than atomos seals; another storage
//! root key -- another TPM, or this one cleared; another PCR 7 -- Secure
//! Boot's state, its keys, db or dbx; PCR 12 not noughts -- a boot
//! configured from outside its image; and otherwise none of those, which
//! is an opening cut short (roadmap M24.79) or a refusal of the TPM's these
//! do not show. A dictionary attack's lockout is none of them: the key is
//! sealed with no PIN, so opening it uses no authorization value, which is
//! all a lockout refuses (TPM 2.0 Part 1, "Dictionary Attack Protection").

use std::path::{Path, PathBuf};

use atomos_init_interface::sealed_key::Refusal;
use atomos_syscall_process::bounded;

/// Where the record of the sealed key lies on the ESP, below where the
/// running machine mounts it, beside [`atomos_init_interface::sealed_key::HOST_KEY`]'s
/// sealed key: an eight-and-three name.
pub const RECORD: &str = "EFI/ATOMOS/ssh/host.rec";

/// PCR 7 as the kernel reads it: Secure Boot's state, its keys, db and dbx.
pub const PCR_7: &str = "/sys/class/tpm/tpm0/pcr-sha256/7";

/// The public area of the TPM's storage root key, as `systemd-tpm2-setup`
/// leaves it at every start before `sysinit.target`: another TPM, or this
/// one cleared, has another.
pub const STORAGE_KEY: &str = "/run/systemd/tpm2-srk-public-key.tpm2b_public";

/// Where PID 1 leaves, under the new root, the record beside the sealed key
/// as it read it: read by the program that says why a key did not open,
/// which does not reach the ESP.
pub const RECORDED: &str = "run/atomos-init/ssh-host-key-recorded";

/// The record's first line: its form's name alone, as no number of a form
/// is written before 1.0 (Q-535).
const FIRST_LINE: &str = "atomos-ssh-host-key-sealed";

/// The largest record read: a public key's line and two hexadecimal
/// values, well inside a kibibyte; nothing is read without a bound.
pub const LARGEST: u32 = 16 << 10;

/// The record of a sealed key: what it is, and the state it was sealed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// The public half, as OpenSSH writes it: its type, then its key in
    /// base64 -- no comment.
    pub key: String,
    /// PCR 7 as the key was sealed to it.
    pub pcr_7: [u8; 32],
    /// The storage root key's public area as the key was sealed under it;
    /// nothing where systemd had not left it.
    pub storage_key: Option<Vec<u8>>,
}

atomos_error::error! {
    /// Why a record does not read: each a way it is not as the sealing writes
    /// it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// It could not be read.
        #[error("it could not be read ({why})")]
        Unread {
            /// What the kernel said.
            why: String,
        },
        /// It is larger than any record is.
        #[error("it is larger than {LARGEST} bytes, which no record is")]
        Large,
        /// A line is not the one the form has there.
        #[error("its line {line} is not {expected}")]
        Line {
            /// Which, counted from one.
            line: usize,
            /// What the form has there.
            expected: &'static str,
        },
        /// The public half is not an SSH public key in base64.
        #[error("its public key is not an SSH key's type and base64")]
        Key,
    }
}

impl Record {
    /// The record as the sealing writes it: one field a line, in one order.
    #[must_use]
    pub fn to_text(&self) -> String {
        let storage_key = self
            .storage_key
            .as_ref()
            .map_or_else(String::new, |storage_key| {
                format!("storage-key {}\n", atomos_hexadecimal::encode(storage_key))
            });
        format!(
            "{FIRST_LINE}\nkey {}\npcr-7 {}\n{storage_key}",
            self.key,
            atomos_hexadecimal::encode(self.pcr_7)
        )
    }

    /// The record `text` writes, no looser than [`Record::to_text`] writes
    /// it.
    ///
    /// # Errors
    ///
    /// [`Malformed::Line`] at the first line that is not the form's, and
    /// [`Malformed::Key`] where the public half is no key.
    pub fn read(text: &[u8]) -> Result<Self, Malformed> {
        let lines: Vec<&str> = std::str::from_utf8(text)
            .ok()
            .and_then(|text| text.strip_suffix('\n'))
            .ok_or(Malformed::Line {
                line: 1,
                expected: "text whose every line ends",
            })?
            .split('\n')
            .collect();
        if lines.first() != Some(&FIRST_LINE) {
            return Err(Malformed::Line {
                line: 1,
                expected: FIRST_LINE,
            });
        }
        // The value of the line `number`, counted from one, which the form
        // names `name`.
        let field = |number: usize, name: &'static str| {
            lines
                .get(number - 1)
                .and_then(|line| line.strip_prefix(name))
                .and_then(|value| value.strip_prefix(' '))
                .ok_or(Malformed::Line {
                    line: number,
                    expected: name,
                })
        };
        let key = field(2, "key")?.to_owned();
        public_key(&key).ok_or(Malformed::Key)?;
        let pcr_7 = hex_of(field(3, "pcr-7")?)
            .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
            .ok_or(Malformed::Line {
                line: 3,
                expected: "pcr-7 and 32 bytes in hexadecimal",
            })?;
        let storage_key = match lines.len() {
            3 => None,
            4 => Some(hex_of(field(4, "storage-key")?).ok_or(Malformed::Line {
                line: 4,
                expected: "storage-key and bytes in hexadecimal",
            })?),
            _ => {
                return Err(Malformed::Line {
                    line: 5,
                    expected: "the record's end",
                });
            }
        };
        Ok(Self {
            key,
            pcr_7,
            storage_key,
        })
    }

    /// The record at `path`, [`LARGEST`] at most: nothing where there is
    /// none.
    ///
    /// # Errors
    ///
    /// [`Malformed::Unread`] where it cannot be read, [`Malformed::Large`]
    /// where it is larger than any record, and those of [`Record::read`].
    pub fn at(path: &Path) -> Result<Option<Self>, Malformed> {
        read_bounded(path, LARGEST)?
            .map(|text| Self::read(&text))
            .transpose()
    }
}

/// The bytes `text` writes in lowercase hexadecimal, a byte two digits;
/// nothing for anything else.
fn hex_of(text: &str) -> Option<Vec<u8>> {
    atomos_hexadecimal::decode::<Vec<u8>>(text)
        .ok()
        .filter(|bytes| !bytes.is_empty())
}

/// The key blob of an OpenSSH public key's line `line` -- its type, a
/// space, its key in base64, and nothing after, in printable ASCII alone,
/// as PID 1 says it on the console -- where the blob names the same type.
fn public_key(line: &str) -> Option<Vec<u8>> {
    let (kind, encoded) = line.split_once(' ')?;
    if kind.is_empty()
        || encoded.contains(' ')
        || !line
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return None;
    }
    let blob = atomos_init_interface::sealed_key::base64(encoded.as_bytes())?;
    let named = blob.get(..4)?;
    let length = u32::from_be_bytes(named.try_into().ok()?) as usize;
    (blob.get(4..4_usize.checked_add(length)?)? == kind.as_bytes()).then_some(blob)
}

/// `path`'s contents, `largest` bytes at most, read through the one
/// bounded read (`atomos_syscall_process::bounded`): nothing where there is
/// none.
fn read_bounded(path: &Path, largest: u32) -> Result<Option<Vec<u8>>, Malformed> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(why) => {
            return Err(Malformed::Unread {
                why: atomos_error::said(&why),
            });
        }
    };
    bounded::read(file, u64::from(largest))
        .map(Some)
        .map_err(|error| match error {
            bounded::Error::Unread { source, .. } => Malformed::Unread {
                why: atomos_error::said(&source),
            },
            bounded::Error::Longer { .. } => Malformed::Large,
        })
}

/// What the record beside the sealed key on the ESP mounted at `esp` says:
/// nothing where there is none.
///
/// # Errors
///
/// Those of [`Record::at`].
pub fn kept(esp: &Path) -> Result<Option<Record>, Malformed> {
    Record::at(&esp.join(RECORD))
}

atomos_error::error! {
    /// Why what was read of the record could not be left for the program that
    /// says why a key did not open.
    #[error(
        "what the record beside the sealed SSH host key says could not be left at {}, so where it \
         does not open its public half is not said",
        path.display()
    )]
    #[derive(Debug)]
    pub struct Unwritten {
        /// Where.
        pub path: PathBuf,
        /// What the kernel said.
        #[source]
        pub why: std::io::Error,
    }
}

/// `record` left at [`RECORDED`] under `root`, readable by all -- it is no
/// secret -- and nothing half written left where it is not.
///
/// # Errors
///
/// [`Unwritten`] where it cannot be written.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the record just written, readable by all"
)]
pub fn leave(root: &Path, record: &Record) -> Result<(), Unwritten> {
    use std::os::unix::fs::PermissionsExt as _;
    let path = root.join(RECORDED);
    std::fs::create_dir_all(path.parent().unwrap_or(root))
        .and_then(|()| std::fs::write(&path, record.to_text()))
        .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)))
        .map_err(|why| {
            let _ = std::fs::remove_file(&path);
            Unwritten { path, why }
        })
}

/// What PID 1 says where what it found of the sealed key could not be left
/// for the units that open or make one -- the words why: neither runs, so
/// the start offers no SSH and makes no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unleft(pub String);

impl std::fmt::Display for Unleft {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            out,
            "what PID 1 found of the SSH host key sealed on the ESP could not be left for the \
             units that open or make one ({}): this start offers no SSH, and no key is made. \
             Start the machine again: the start that opens the key serves it again.",
            self.0
        )
    }
}

/// Why the sealed key did not open at this start. [`Cause::Refused`] is PID
/// 1's own, said as it refuses the file, before any unit runs; of the rest,
/// the first that holds ([`Unopened::read`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    /// PID 1 refused the sealed key before anything opened it: damaged, or
    /// sealed otherwise than atomos seals it.
    Refused(Refusal),
    /// PCR 12 is not there: the machine shows no TPM -- off in its
    /// firmware, or gone.
    NoTpm,
    /// The TPM's storage root key is another than the one the key was
    /// sealed under: another TPM -- a board replaced -- or this one
    /// cleared.
    OtherTpm,
    /// PCR 7 holds another value than the key was sealed to: Secure Boot's
    /// state changed -- switched, its keys, or a db or dbx update.
    SecureBoot {
        /// PCR 7 as the key was sealed to it.
        sealed: [u8; 32],
        /// PCR 7 at this start.
        now: [u8; 32],
    },
    /// PCR 12 holds anything but noughts: this boot configured the kernel
    /// from outside its image, and the key opens only at a boot that did
    /// not (decision 0065).
    Configured {
        /// What PCR 12 holds.
        value: String,
    },
    /// None of those: the opening was cut short -- systemd 257 may count it
    /// done while it still opens and stop it (roadmap M24.79) -- or the TPM
    /// refused for a reason these do not show, which its unit's journal
    /// holds in `systemd-creds`' words.
    Unshown,
}

/// The step that ends a state no step brings back: the machine makes no
/// other key by itself; installing it anew -- a new ESP, the owner's act --
/// is what makes one, sealed at that installation's first start (roadmap
/// M4.276).
const INSTALL_ANEW: &str = "the machine makes no other key by itself: installing it anew, the \
                            owner's act, is what makes one, sealed at its first start and \
                            admitted to the project (atomos ssh admit)";

impl Cause {
    /// The next step the cause names: the one that brings the kept key
    /// back where its state can come back, and installing anew where it
    /// cannot -- never a restart where the cause stays at every start.
    #[must_use]
    pub fn next_step(&self) -> String {
        match self {
            Self::Refused(refusal) => refused_step(refusal),
            Self::NoTpm => format!(
                "Switch the machine's TPM on in its firmware and start it again: the start that \
                 opens the key serves it again. Where the TPM is gone, {INSTALL_ANEW}."
            ),
            Self::OtherTpm => format!(
                "Where the TPM the key was sealed to was only taken out, put it back, or the \
                 board that holds it, and start the machine again. Where it was cleared, or is \
                 gone with its board, the key opens nowhere again: {INSTALL_ANEW}."
            ),
            Self::SecureBoot { .. } => format!(
                "Where Secure Boot was switched off or its keys were changed by hand, bring that \
                 state back and start the machine again. Where db, dbx or the firmware was \
                 updated, the key opens under no state to come: never roll dbx back, which lets \
                 revoked boot programs in again; {INSTALL_ANEW}."
            ),
            Self::Configured { .. } => "Start the machine without a command line, add-on or \
                                        credential from outside its image: the start that \
                                        opens the key serves it again."
                .to_owned(),
            Self::Unshown => format!(
                "Start the machine again once: an opening cut short (roadmap M24.79) opens at \
                 the next start. Where this finding comes back, the TPM refuses the key for a \
                 reason no start can read, which the opening unit's journal holds in \
                 systemd-creds' words: {INSTALL_ANEW}."
            ),
        }
    }
}

/// The next step for a file PID 1 refused, by why: the image's policy key
/// another, or none, which putting the file back does not change; the ESP
/// not read; or the file damaged or sealed otherwise than atomos seals --
/// the machine's own put back where a copy is kept.
fn refused_step(refusal: &Refusal) -> String {
    match refusal {
        Refusal::OtherKey | Refusal::NoPolicy | Refusal::PolicyUnread { .. } => format!(
            "The image this start runs holds the key to another PCR policy than the sealed key \
             was sealed to, or none: start the version that sealed it, which the boot menu \
             shows, and the key serves again. Where no such version is left, {INSTALL_ANEW}."
        ),
        Refusal::Unread { .. } => "The ESP could not be read: look at the disk the machine \
                                   starts from -- its cable, its health -- and start it again: \
                                   a start that reads the key and opens it serves it again."
            .to_owned(),
        Refusal::Large
        | Refusal::NotBase64
        | Refusal::Short
        | Refusal::Sealed(_)
        | Refusal::Bound(_)
        | Refusal::Bank(_)
        | Refusal::Policed(_) => Missing::next_step(),
    }
}

impl std::fmt::Display for Cause {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoTpm => out.write_str("the machine shows no TPM"),
            Self::Refused(refusal) => write!(
                out,
                "PID 1 refused it before it was opened, as {}",
                atomos_error::said(refusal)
            ),
            Self::OtherTpm => out.write_str(
                "the TPM's storage root key is another than the one it was sealed under: \
                 another TPM, or this one cleared",
            ),
            Self::SecureBoot { sealed, now } => write!(
                out,
                "PCR 7 holds {}, not {} as when it was sealed: Secure Boot's state changed -- its \
                 keys, db or dbx",
                atomos_hexadecimal::encode(now),
                atomos_hexadecimal::encode(sealed)
            ),
            Self::Configured { value } => write!(
                out,
                "PCR 12 holds {value}, not noughts: this boot configured the kernel from outside \
                 its image"
            ),
            Self::Unshown => out.write_str(
                "nothing this start can compare with its record -- the TPM's storage root key, \
                 PCR 7, PCR 12 -- shows a change: its opening was cut short, or the TPM refused \
                 it for a reason the opening unit's journal says",
            ),
        }
    }
}

/// What a start found of a sealed key that did not open: why, and the kept
/// key's public half, where its record says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unopened {
    /// Why.
    pub cause: Cause,
    /// The kept key's public half, its type and its key in base64, where
    /// PID 1 read its record.
    pub key: Option<String>,
}

/// What [`Unopened::read`] reads, and where: on a running machine,
/// `crate::sealing::Places::identity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// PCR 7 as the kernel reads it ([`PCR_7`]).
    pub pcr_7: PathBuf,
    /// PCR 12 as the kernel reads it ([`crate::sealing::PCR_12`]).
    pub pcr_12: PathBuf,
    /// The storage root key's public area ([`STORAGE_KEY`]).
    pub storage_key: PathBuf,
    /// What PID 1 left of the record ([`RECORDED`]).
    pub recorded: PathBuf,
}

/// A PCR as the kernel reads it at `path`, in hexadecimal: nothing where
/// it is not there or not a digest.
fn pcr(path: &Path) -> Option<[u8; 32]> {
    let read = std::fs::read(path).ok()?;
    let text = std::str::from_utf8(&read).ok()?.trim_end_matches('\n');
    atomos_hexadecimal::decode_either_case(text).ok()
}

impl Unopened {
    /// Why the sealed key PID 1 handed on from `places` did not open, and
    /// the kept key's public half where PID 1 left its record: the first
    /// cause that holds, in [`Cause`]'s order. What cannot be read or
    /// compared -- no record, a storage root key on one side only, a PCR 7
    /// that is no digest -- shows no change.
    #[must_use]
    pub fn read(places: &Places) -> Self {
        let record = read_bounded(&places.recorded, LARGEST)
            .ok()
            .flatten()
            .and_then(|text| Record::read(&text).ok());
        let key = record.as_ref().map(|record| record.key.clone());
        let cause = match std::fs::read(&places.pcr_12) {
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => Cause::NoTpm,
            pcr_12 => {
                let storage_key = std::fs::read(&places.storage_key).ok();
                let pcr_7 = pcr(&places.pcr_7);
                let configured = pcr_12.ok().and_then(|value| {
                    let value = String::from_utf8_lossy(&value).trim_end().to_owned();
                    (value.is_empty() || value.bytes().any(|digit| digit != b'0')).then_some(value)
                });
                if let Some((sealed, now)) = record
                    .as_ref()
                    .and_then(|record| record.storage_key.as_ref().zip(storage_key.as_ref()))
                    && sealed != now
                {
                    Cause::OtherTpm
                } else if let Some((sealed, now)) = record
                    .as_ref()
                    .map(|record| record.pcr_7)
                    .zip(pcr_7)
                    .filter(|(sealed, now)| sealed != now)
                {
                    Cause::SecureBoot { sealed, now }
                } else if let Some(value) = configured {
                    Cause::Configured { value }
                } else {
                    Cause::Unshown
                }
            }
        };
        Self { cause, key }
    }
}

impl std::fmt::Display for Unopened {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kept = self.key.as_ref().map_or_else(
            || "No record PID 1 read beside it says which key is kept.".to_owned(),
            |key| format!("The kept key is {key}."),
        );
        write!(
            out,
            "the SSH host key sealed on the ESP did not open at this start, and is kept: {}. This \
             start offers no SSH, and no key is made in its place. {kept} {}",
            self.cause,
            self.cause.next_step()
        )
    }
}

/// What a start found where no sealed key is on the ESP and the
/// installation's mark that one is to be made is not there either
/// (`crate::sealed_key::Handed::Missing`): the machine had a key -- the
/// mark goes once one is put -- or its ESP lost both; either way no key is
/// made, as one made would be another identity (roadmap M4.276).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// The key the record beside its place names, where one reads there.
    pub key: Option<String>,
}

impl Missing {
    /// The next step: the machine's own key put back where a copy of it is
    /// kept -- the way back to its identity; atomos keeps none -- or else
    /// what installing anew does.
    #[must_use]
    pub fn next_step() -> String {
        format!(
            "Where a copy of the sealed key this machine wrote at EFI/ATOMOS/ssh/host.tpm on its \
             ESP is kept, put it back and start the machine again: a start that opens it serves \
             it again; atomos keeps none. Where none is kept, {INSTALL_ANEW}."
        )
    }
}

impl std::fmt::Display for Missing {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named = self.key.as_ref().map_or_else(
            || {
                "No record on the ESP says which key the machine had: the ESP lost both, was not \
                 mounted, or this machine was never installed onto it"
                    .to_owned()
            },
            |key| format!("The record beside its place names {key}, which the machine had"),
        );
        write!(
            out,
            "no sealed SSH host key is on the ESP, and no installation's mark says one is to be \
             made at this start: no key is made, as one made would be another identity, and \
             this start offers no SSH. {named}. {}",
            Self::next_step()
        )
    }
}
