// SPDX-License-Identifier: Apache-2.0

//! The secrets a machine keeps sealed to its TPM on the ESP, held to how
//! atomos seals them before anything opens them: the SSH host key a machine
//! whose vault keeps none (decision 0065, [`HOST_KEY`]), and the vault's
//! passphrase where the TPM opens the vault (decision 0258, [`VAULT`]) --
//! which atomos Setup stages sealed to PCR 7 alone beside the signed policy,
//! and the machine seals again in full at its first start.
//!
//! The ESP is not signed: whoever holds the disk for a moment writes it.
//! And `systemd-creds decrypt` takes how a credential is sealed from the
//! credential itself -- told `--with-key=` and a public key, systemd 257
//! opens one sealed with a host secret all the same, and one sealed with
//! its null key everywhere but where a TPM is present and Secure Boot on. A
//! credential planted there
//! would make the machine answer with a host key its planter knows. So PID
//! 1 reads the credential's headers, which are not encrypted, and hands it
//! on to be opened only where it is sealed exactly as atomos's unit seals
//! it: to the TPM by the image's PCR public key for PCR 11, and to PCR 7
//! and PCR 12 by their SHA-256 values. Anything else is refused and said:
//! nothing opens it, the machine makes a new key, and that is sealed in its
//! place.
//!
//! What this does not stop, and no reading of a header can: a credential
//! sealed exactly so by someone who could seal to this machine's TPM -- who
//! ran code on it, or knows its storage key's public half -- opens as the
//! machine's own does (`docs/modules/ssh.md`).
//!
//! The headers are systemd's (`src/shared/creds-util.c`, systemd 257), in
//! little-endian order, each padded to eight bytes:
//!
//! | Header | Fields |
//! |---|---|
//! | the credential's | the sealing's ID (16 bytes), the key's, a block's, the IV's and the tag's sizes (4 each), the IV |
//! | the TPM's | the PCRs bound by value (8), their bank (2), the storage key's algorithm (2), the sealed object's and the policy's sizes (4 each), both |
//! | the public key's | the PCRs the signed policy is for (8), the key's size (4), the key as the file it was read from holds it |
//!
//! The file is the credential in base64, as `systemd-creds encrypt` writes
//! it. Read here rather than by OpenSSL (Q-205): PID 1 links no
//! cryptography library -- the kernel hashes for it (`sys`) -- and base64 is
//! no cryptography.

use std::io::Read as _;
use std::path::{Path, PathBuf};

/// A secret kept sealed on the ESP: where it lies, where each verdict on it
/// is left under the new root, and the sealings it is taken in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    /// What it is, as the console says it: `SSH host key`.
    pub what: &'static str,
    /// Where it lies on the ESP, below where the running machine mounts it.
    pub sealed: &'static str,
    /// Where a credential sealed as atomos seals it is handed on to be
    /// opened, under the new root: the copy that was read, which the unit
    /// that opens it opens -- never the ESP's file, which could change after
    /// it was read.
    pub handed: &'static str,
    /// Where it is said, under the new root, that the copy handed on is one
    /// staged -- bound to fewer PCRs by value than the full seal -- which the
    /// machine seals again in full: none for a secret never staged.
    pub staged: Option<&'static str>,
    /// Where why a credential was refused is left, under the new root, one
    /// line: what the claims say.
    pub refused: &'static str,
    /// Where it is left, under the new root, that the ESP kept none: a first
    /// boot -- a boot that left none of the three said nothing of it.
    pub none: &'static str,
    /// The PCRs a staged credential is bound to by value, where it may be
    /// staged at all.
    pub stage_bound: Option<u64>,
}

/// The SSH host key of a machine whose vault keeps none: the ssh module's
/// `SSH_HOST_KEY_SEALED` and its neighbours, never staged.
pub const HOST_KEY: Kept = Kept {
    what: "SSH host key",
    sealed: "EFI/atomos/ssh/host.tpm",
    handed: "run/atomos-init/ssh-host-key.tpm",
    staged: None,
    refused: "run/atomos-init/ssh-host-key-refused",
    none: "run/atomos-init/ssh-host-key-none",
    stage_bound: None,
};

/// The vault's passphrase where the TPM opens the vault (decision 0258):
/// `atomos_config::schema::vault::SEALED` and its neighbours; staged by
/// atomos Setup bound to PCR 7 alone, as Setup's own start measures PCR 12
/// otherwise than the system's.
pub const VAULT: Kept = Kept {
    what: "vault's passphrase",
    sealed: "EFI/atomos/vault/vault.tpm",
    handed: "run/atomos-init/vault.tpm",
    staged: Some("run/atomos-init/vault-staged"),
    refused: "run/atomos-init/vault-refused",
    none: "run/atomos-init/vault-none",
    stage_bound: Some(1 << 7),
};

/// The largest credential read: a sealed host key is a kibibyte and a half
/// of base64, and PID 1 reads nothing without a bound.
pub const LARGEST: u32 = 64 << 10;

/// The one sealing atomos writes: systemd's `tpm2-with-public-key`.
const TPM2_WITH_PUBLIC_KEY: [u8; 16] = [
    0xfa, 0xf7, 0xeb, 0x93, 0x41, 0xe3, 0x41, 0x2c, 0xa1, 0xa4, 0x36, 0xf9, 0x5a, 0x29, 0x36, 0x2f,
];

/// systemd's `null`: no key at all.
const NULL: [u8; 16] = [
    0x05, 0x84, 0x69, 0xda, 0xf6, 0xf5, 0x43, 0x24, 0x80, 0x05, 0x49, 0xda, 0x0f, 0x8e, 0xa2, 0xfb,
];

/// systemd's `host`: the host secret alone.
const HOST: [u8; 16] = [
    0x5a, 0x1c, 0x6a, 0x86, 0xdf, 0x9d, 0x40, 0x96, 0xb1, 0xd5, 0xa6, 0x5e, 0x08, 0x62, 0xf1, 0x9a,
];

/// systemd's `tpm2`: the TPM, by PCR values alone.
const TPM2: [u8; 16] = [
    0x0c, 0x7c, 0xc0, 0x7b, 0x11, 0x76, 0x45, 0x91, 0x9c, 0x4b, 0x0b, 0xea, 0x08, 0xbc, 0x20, 0xfe,
];

/// systemd's `host+tpm2-with-public-key`: a host secret beside the TPM.
const HOST_AND_TPM2_WITH_PUBLIC_KEY: [u8; 16] = [
    0xaf, 0x49, 0x50, 0xa8, 0x49, 0x13, 0x4e, 0xb1, 0xa7, 0x38, 0x46, 0x30, 0x4f, 0xf3, 0x0c, 0x05,
];

/// The PCRs atomos binds by their values: 7, Secure Boot's state, and 12,
/// what configured the kernel from outside the image.
pub const BOUND: u64 = (1 << 7) | (1 << 12);

/// The PCR the image's signed policy is for: 11, the UKI and the boot's
/// phases.
pub const POLICED: u64 = 1 << 11;

/// The bank the PCRs are read in: the TPM's SHA-256.
pub const SHA256: u16 = 0x000b;

/// How a credential is sealed, by the ID its header begins with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealing {
    /// systemd's null key, which anyone may seal with.
    Null,
    /// A host secret alone.
    Host,
    /// The TPM, by PCR values alone.
    Tpm2,
    /// The TPM by a signed policy, which is atomos's.
    Tpm2WithPublicKey,
    /// A host secret beside the TPM's signed policy.
    HostAndTpm2WithPublicKey,
    /// Another of systemd's, by its ID.
    Other([u8; 16]),
}

impl Sealing {
    /// The sealing whose ID is `id`.
    #[must_use]
    pub fn of(id: [u8; 16]) -> Self {
        match id {
            NULL => Self::Null,
            HOST => Self::Host,
            TPM2 => Self::Tpm2,
            TPM2_WITH_PUBLIC_KEY => Self::Tpm2WithPublicKey,
            HOST_AND_TPM2_WITH_PUBLIC_KEY => Self::HostAndTpm2WithPublicKey,
            other => Self::Other(other),
        }
    }
}

impl std::fmt::Display for Sealing {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => out.write_str("with systemd's null key, which anyone may seal with"),
            Self::Host => out.write_str("with a host secret alone, not to the TPM"),
            Self::Tpm2 => {
                out.write_str("to the TPM by PCR values alone, not by the image's policy")
            }
            Self::Tpm2WithPublicKey => out.write_str("to the TPM by a signed PCR policy"),
            Self::HostAndTpm2WithPublicKey => {
                out.write_str("with a host secret beside the TPM, which atomos never seals with")
            }
            Self::Other(id) => write!(out, "in a way atomos never seals ({})", hex::encode(id)),
        }
    }
}

/// PCRs, by the mask a header holds them in: said as `7+12`, as
/// `systemd-creds` is told them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcrs(pub u64);

impl std::fmt::Display for Pcrs {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let named: Vec<String> = (0..64)
            .filter(|pcr| (self.0 >> pcr) & 1 == 1)
            .map(|pcr| pcr.to_string())
            .collect();
        if named.is_empty() {
            out.write_str("none")
        } else {
            out.write_str(&named.join("+"))
        }
    }
}

/// Why a credential is not handed on to be opened: each a way it is not
/// sealed as atomos seals it, said as the reason a boot makes a new key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The file could not be read.
    #[error("it could not be read ({why})")]
    Unread {
        /// What the kernel said.
        why: String,
    },
    /// The file is larger than any credential atomos seals.
    #[error("it is larger than {LARGEST} bytes, which no sealed key is")]
    Large,
    /// The file is not base64.
    #[error("it is not base64, as systemd-creds writes a credential")]
    NotBase64,
    /// The credential ends before its headers do.
    #[error("it ends before its headers do")]
    Short,
    /// It is sealed otherwise than to the TPM by a signed policy.
    #[error("it is sealed {0}")]
    Sealed(Sealing),
    /// The PCRs bound by their values are not 7 and 12.
    #[error("it is bound to PCR {0} by value, not to PCR 7+12")]
    Bound(Pcrs),
    /// The PCRs are read in another bank than SHA-256.
    #[error("its PCRs are read in the bank {0:#06x}, not SHA-256")]
    Bank(u16),
    /// The signed policy is for other PCRs than 11.
    #[error("its signed policy is for PCR {0}, not PCR 11")]
    Policed(Pcrs),
    /// It is sealed to another public key than the image's.
    #[error("it is sealed to another public key than the image's")]
    OtherKey,
    /// The image carries no signed PCR policy to hold it to.
    #[error("the image carries no signed PCR policy to hold it to")]
    NoPolicy,
    /// The image's PCR public key could not be read.
    #[error("the image's PCR public key could not be read ({why})")]
    PolicyUnread {
        /// What the kernel said.
        why: String,
    },
}

/// How a credential taken is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// In full: to PCR 7 and PCR 12 by their values ([`BOUND`]).
    Full,
    /// Staged: to the PCRs its [`Kept::stage_bound`] names alone, which the
    /// machine seals again in full.
    Staged,
}

/// Whether `file` -- a credential as the ESP keeps it, in base64 -- is
/// sealed exactly as atomos seals `kept`: to the TPM by `policy_key`, the
/// image's PCR public key as the file systemd reads it holds it, for
/// PCR 11, and to PCR 7 and PCR 12 by their SHA-256 values -- or, where
/// `kept` may be staged, to the PCRs it is staged to alone.
///
/// # Errors
///
/// The first [`Refusal`] it meets, in the order the headers are read.
pub fn check(file: &[u8], policy_key: &[u8], kept: &Kept) -> Result<Form, Refusal> {
    let credential = base64(file).ok_or(Refusal::NotBase64)?;
    let mut at = Reader {
        bytes: &credential,
        at: 0,
    };
    match Sealing::of(at.array()?) {
        Sealing::Tpm2WithPublicKey => {}
        other => return Err(Refusal::Sealed(other)),
    }
    // The key's, a block's and the tag's sizes, which systemd holds the
    // cipher to; the IV's, which says where the next header begins.
    at.take(8)?;
    let iv = at.u32()?;
    at.take(4)?;
    at.take(iv as usize)?;
    at.pad()?;
    // The TPM's.
    let bound = at.u64()?;
    let bank = at.u16()?;
    at.take(2)?;
    let (object, policy) = (at.u32()?, at.u32()?);
    at.take(object as usize)?;
    at.take(policy as usize)?;
    at.pad()?;
    // The public key's.
    let policed = at.u64()?;
    let size = at.u32()?;
    let key = at.take(size as usize)?;
    let form = if bound == BOUND {
        Form::Full
    } else if Some(bound) == kept.stage_bound {
        Form::Staged
    } else {
        return Err(Refusal::Bound(Pcrs(bound)));
    };
    if bank != SHA256 {
        return Err(Refusal::Bank(bank));
    }
    if policed != POLICED {
        return Err(Refusal::Policed(Pcrs(policed)));
    }
    if key != policy_key {
        return Err(Refusal::OtherKey);
    }
    Ok(form)
}

/// The headers, read from the front, each field where the one before ended.
struct Reader<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl<'b> Reader<'b> {
    /// The next `length` bytes, where the credential holds them.
    fn take(&mut self, length: usize) -> Result<&'b [u8], Refusal> {
        let end = self.at.checked_add(length).ok_or(Refusal::Short)?;
        let taken = self.bytes.get(self.at..end).ok_or(Refusal::Short)?;
        self.at = end;
        Ok(taken)
    }

    /// The next `N` bytes.
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Refusal> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, Refusal> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, Refusal> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, Refusal> {
        self.array().map(u64::from_le_bytes)
    }

    /// Past the noughts that pad a header to eight bytes.
    fn pad(&mut self) -> Result<(), Refusal> {
        let over = self.at % 8;
        if over != 0 {
            self.take(8 - over)?;
        }
        Ok(())
    }
}

/// The bytes `text` writes in standard base64, as `systemd-creds` writes
/// it and no looser than systemd reads it: whole groups of four, padded,
/// the bits padding leaves over noughts, a space, a tab or a line's end
/// anywhere skipped. Nothing for anything else.
#[must_use]
pub fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .iter()
        .copied()
        .filter(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        .collect();
    let unpadded = digits
        .strip_suffix(b"==")
        .or_else(|| digits.strip_suffix(b"="))
        .unwrap_or(&digits);
    if !digits.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(unpadded.len() / 4 * 3 + 2);
    for chunk in unpadded.chunks(4) {
        let mut value = 0u32;
        for byte in chunk {
            value = (value << 6) | u32::from(sextet(*byte)?);
        }
        // What padding leaves over of the last character is noughts.
        let over = 6 * (4 - chunk.len());
        if value & ((1 << (2 * (4 - chunk.len()))) - 1) != 0 {
            return None;
        }
        let bytes = (value << over).to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

/// The six bits a base64 character stands for.
fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// What came of the sealed secret on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Handed {
    /// The ESP keeps none -- a first boot, or a machine that seals none --
    /// and [`Kept::none`] says so.
    Nothing,
    /// It is sealed as atomos seals it, in the form named, and handed on to
    /// be opened -- a staged one said so at [`Kept::staged`].
    Handed(Form),
    /// It is not, and why is left for the claim.
    Refused(Refusal),
}

/// Why what came of the sealed secret could not be left in the new root.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file could not be written.
    #[error("writing {}: {why}", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// The secret `kept` seals on the ESP mounted at `esp`, held to the image's
/// PCR public key that [`crate::policy::hand`] handed into `root`: copied
/// to [`Kept::handed`] where it is sealed as atomos seals it -- and, where
/// staged, said so at [`Kept::staged`] -- why it is not written to
/// [`Kept::refused`] where it is not, and [`Kept::none`] written where the
/// ESP keeps none.
///
/// # Errors
///
/// [`Error::Unwritten`] where the copy, the mark or the refusal cannot be
/// written; nothing half written is left.
pub fn hand(esp: &Path, root: &Path, kept: &Kept) -> Result<Handed, Error> {
    let verdict = match read(&esp.join(kept.sealed)) {
        Ok(None) => Ok(None),
        Ok(Some(file)) => {
            let path = root.join(crate::policy::TO).join(crate::policy::FILES[1]);
            match std::fs::read(&path) {
                Ok(key) => check(&file, &key, kept).map(|form| Some((file, form))),
                Err(why) if why.kind() == std::io::ErrorKind::NotFound => Err(Refusal::NoPolicy),
                Err(why) => Err(Refusal::PolicyUnread {
                    why: atomos_error::said(&why),
                }),
            }
        }
        Err(refusal) => Err(refusal),
    };
    match verdict {
        Ok(None) => {
            let said = format!("the ESP keeps no sealed {}\n", kept.what);
            left(&root.join(kept.none), said.as_bytes(), 0o444)?;
            Ok(Handed::Nothing)
        }
        Ok(Some((file, form))) => {
            let handed = root.join(kept.handed);
            left(&handed, &file, 0o400)?;
            if let (Form::Staged, Some(staged)) = (form, kept.staged) {
                let said = format!(
                    "the {} handed on is the one staged, which this start seals again in full\n",
                    kept.what
                );
                if let Err(error) = left(&root.join(staged), said.as_bytes(), 0o444) {
                    // A staged copy not said as one would be taken for the
                    // full seal, and never sealed again.
                    let _ = std::fs::remove_file(&handed);
                    return Err(error);
                }
            }
            Ok(Handed::Handed(form))
        }
        Err(refusal) => {
            let said = format!("{}\n", atomos_error::said(&refusal));
            left(&root.join(kept.refused), said.as_bytes(), 0o444)?;
            Ok(Handed::Refused(refusal))
        }
    }
}

/// What [`spread`] found on another ESP, and did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spread {
    /// The ESP is another machine's, or no machine's: it keeps no ID, or
    /// another than this machine's. Nothing is written there.
    Another,
    /// It keeps the seal the machine started with already.
    Alike,
    /// It kept another -- the one atomos Setup staged, or none -- and keeps
    /// the machine's now.
    Replaced,
}

/// `kept`'s seal on `volume`, another ESP than the one the machine started
/// from, made `full`, the seal sealed in full that ESP keeps -- where
/// `volume` is of this machine's boot set, its ID `id` as the machine's:
/// atomos Setup stages the seal on every ESP of the boot set, and the
/// machine seals it again in full on the one it started from alone
/// (decision 0258). Put in place in one write of its directory entry, as
/// [`crate::esp::shared::Shared::put`] puts a file: what was there before
/// is read whole until then.
///
/// PID 1 reads here a volume that may be no one's it knows -- a removable
/// disk attached at boot among them -- so neither file is read past its
/// bound, whatever its directory entry says: an ID larger than
/// [`crate::esp::ID_LONGEST`] is none, and the volume another's; a seal
/// larger than [`LARGEST`] is no sealed key, and is replaced.
///
/// # Errors
///
/// What the volume said: a damaged chain, no room, or the disk.
pub fn spread(
    volume: &mut crate::esp::shared::Shared<'_>,
    kept: &Kept,
    (id, full): (&str, &[u8]),
) -> Result<Spread, crate::esp::shared::Error> {
    use crate::esp::shared::Error;
    let ours = match volume.file(crate::esp::ID_FILE, crate::esp::ID_LONGEST) {
        Ok(content) => content
            .and_then(|content| crate::esp::machine_id(&content))
            .is_some_and(|found| found == id),
        Err(Error::Larger { .. }) => false,
        Err(other) => return Err(other),
    };
    if !ours {
        return Ok(Spread::Another);
    }
    let alike = match volume.file(kept.sealed, LARGEST) {
        Ok(content) => content.as_deref() == Some(full),
        Err(Error::Larger { .. }) => false,
        Err(other) => return Err(other),
    };
    if alike {
        return Ok(Spread::Alike);
    }
    volume.put(kept.sealed, full)?;
    Ok(Spread::Replaced)
}

/// [`spread`] onto the ESP at `partition`, opened as a whole, and synced
/// where something was written.
///
/// # Errors
///
/// As [`spread`]; and an ESP that could not be opened or synced.
pub fn spread_onto(
    partition: &Path,
    kept: &Kept,
    sealed: (&str, &[u8]),
) -> Result<Spread, crate::esp::shared::Error> {
    use std::io::Seek as _;

    use crate::esp::shared::{Error, Shared};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(partition)
        .map_err(Error::Io)?;
    let bytes = file.seek(std::io::SeekFrom::End(0)).map_err(Error::Io)?;
    let spread = spread(&mut Shared::open(&file, 0, bytes)?, kept, sealed)?;
    if spread == Spread::Replaced {
        file.sync_all().map_err(Error::Io)?;
    }
    Ok(spread)
}

/// `contents` written to `path` at `mode`, its directory made: nothing half
/// written left to be taken for the whole.
#[expect(
    clippy::disallowed_methods,
    reason = "what the sealed key's start leaves is read-only, 0444 or 0400: data, never started"
)]
fn left(path: &Path, contents: &[u8], mode: u32) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = path.parent().unwrap_or(path);
    if let Err(why) = std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::write(path, contents))
        .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)))
    {
        let _ = std::fs::remove_file(path);
        return Err(Error::Unwritten {
            path: path.to_path_buf(),
            why,
        });
    }
    Ok(())
}

/// The file at `path`, [`LARGEST`] at most: nothing where there is none.
fn read(path: &Path) -> Result<Option<Vec<u8>>, Refusal> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(why) => {
            return Err(Refusal::Unread {
                why: atomos_error::said(&why),
            });
        }
    };
    let mut contents = Vec::new();
    file.take(u64::from(LARGEST) + 1)
        .read_to_end(&mut contents)
        .map_err(|why| Refusal::Unread {
            why: atomos_error::said(&why),
        })?;
    if contents.len() > LARGEST as usize {
        return Err(Refusal::Large);
    }
    Ok(Some(contents))
}
