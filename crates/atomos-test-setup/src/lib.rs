// SPDX-License-Identifier: Apache-2.0

//! `atomos test`'s stand-in for atomos Setup (roadmap M8.24) on a machine
//! whose TPM opens its vault (decision 0258 as amended 2026-12-23,
//! D-20261223-0242): what Setup's installation does with the vault's seal,
//! done once at the first start of a test machine, which then starts again
//! as Setup's installation ends.
//!
//! It seals the secret the test hands it through `atomos-tpm`'s one seal
//! function ([`atomos_tpm::vault::seal`]), under the moment of the next
//! start -- the image's PCR-policy key for PCR 11, PCR 12 at noughts, and
//! PCR 7 as the next start holds it, which for a test machine that enrols
//! nothing is the value it holds now -- and writes it on each ESP's place
//! it is named, each synced before the next. It never seals in an image
//! that ships: it is laid in the test's layer alone, and the program that
//! seals at installation is atomos Setup's. Everything after it is the
//! machine's own: the keyring opens the seal at every start, and the first
//! start writes nothing.
//!
//! Its words: `atomos-test-setup <secret> <policy key> <place>...` --
//! the file systemd handed the secret in, the image's PCR public key as
//! `atomos-init` hands it to systemd, and the seal's place on each ESP.
//!
//! And `atomos-test-setup nv <count>`, on a machine that takes updates:
//! atomos's NV indices defined in the TPM as Setup defines them at
//! installation, through the one call Setup makes
//! ([`atomos_tpm::nv::lay`], decision 0094 as amended 2026-12-26) -- the
//! minimum counted to `<count>`, the installed version's day, and the
//! record of the last version marked good written with it under the policy
//! PCR 7 of this start makes, which a test machine, enrolling nothing,
//! keeps -- where the TPM holds no index at any of atomos's handles: on a
//! machine installed already, it lays nothing, as Setup installs once and
//! nothing at run time defines an index.
//!
//! And, for the breaker of the claim `updates:recorded`,
//! `atomos-test-setup nv lower <kept>` and `atomos-test-setup nv restore
//! <kept>`: the record lowered by one, what it held kept in `<kept>`, and
//! written back from there -- each by the record's
//! write policy, as a start of atomos's writes it.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::tpm::{Device, LARGEST_SECRET, NvWriter, Tpm};
use atomos_journal::Priority;
use atomos_tpm::nv::Held;
use atomos_tpm::policy::{Moment, PolicyKey};
use atomos_tpm_model::{NvIndex, Record};

/// Why nothing was sealed, or sealed nowhere.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The words are not a secret's file, a key's and at least one place.
    #[error(
        "it is run as `atomos-test-setup <secret> <policy key> <place>...`, \
         `atomos-test-setup {NV} <count>` or \
         `atomos-test-setup {NV} {LOWER}|{RESTORE}|{FOREIGN}|{OWN} <kept>`, \
         not with {0} words"
    )]
    Words(usize),
    /// The count of `nv` is none.
    #[error("{0:?} is no count of a day: `atomos-test-setup {NV} <count>`")]
    Count(String),
    /// A file it was named could not be read.
    #[error("{} could not be read: {why}", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: String,
    },
    /// What `lower` keeps could not be written.
    #[error("{} could not be written: {why}", path.display())]
    Unkept {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: String,
    },
    /// The secret is empty, or larger than a sealed object holds.
    #[error("the secret is {0} bytes, where a seal holds 1 to {LARGEST_SECRET}")]
    Secret(usize),
    /// The TPM, the policy key or the seal refused.
    #[error(transparent)]
    Tpm(#[from] atomos_tpm::Error),
    /// The TPM answered no value for PCR 7.
    #[error("the TPM answered no value for PCR 7")]
    Pcr7,
    /// No place was written.
    #[error("the seal was written on none of the {0} places it was named")]
    Nowhere(usize),
    /// The record of the last version marked good is not one the machine's
    /// branch writes: not defined, or under another policy.
    #[error("{index} is {0}: it is neither lowered nor written back", index = NvIndex::Proven)]
    Record(&'static str),
    /// What `lower` kept is no count of eight bytes.
    #[error("{} holds {bytes} bytes, where a count kept is 8", path.display())]
    Kept {
        /// The file.
        path: PathBuf,
        /// How many bytes it holds.
        bytes: usize,
    },
    /// The index `foreign` set is not there as it was set: taken away,
    /// written or defined anew by what found it.
    #[error(
        "the index another program's stood for at the handle of {0} is not there as it was set: \
         taken away, written or defined anew"
    )]
    Touched(NvIndex),
    /// What `foreign` kept names no index of atomos's taken the place of.
    #[error(
        "{} says {said:?}, which names no index of atomos's and what it held",
        path.display()
    )]
    Unnamed {
        /// The file.
        path: PathBuf,
        /// What it says.
        said: String,
    },
}

/// `atomos-test-setup` run with `words` -- its arguments -- on the TPM on
/// `device`: the secret sealed and written, each place's outcome said to
/// `say`, and [`atomos_test_world::SETUP_SEALED`] said once it holds.
///
/// # Errors
///
/// The [`Failure`] that stopped it.
pub fn run(
    device: Device,
    words: &[String],
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    if let [first, count] = words
        && first == NV
    {
        return provisioned(device, count, say);
    }
    if let [first, act, kept] = words
        && first == NV
    {
        let kept = Path::new(kept);
        return match act.as_str() {
            LOWER => lowered(device, kept, say),
            RESTORE => restored(device, kept, say),
            FOREIGN => foreign(device, kept, say),
            OWN => own(device, kept, say),
            _ => Err(Failure::Words(words.len())),
        };
    }
    let [secret, key, places @ ..] = words else {
        return Err(Failure::Words(words.len()));
    };
    if places.is_empty() {
        return Err(Failure::Words(words.len()));
    }
    // Wiped once sealed, as every secret of atomos's is.
    let secret = atomos_secret::Bytes::from(read(Path::new(secret), LARGEST_SECRET as u64 + 1)?);
    let secret = secret.expose_secret();
    if secret.is_empty() || secret.len() > LARGEST_SECRET {
        return Err(Failure::Secret(secret.len()));
    }
    let key = PolicyKey::read(&read(Path::new(key), 64 << 10)?)?;
    let places: Vec<PathBuf> = places.iter().map(PathBuf::from).collect();
    // The next start's PCR 7: a test machine enrols nothing between.
    let (mut tpm, parent, secure_boot) = opened(device)?;
    let moment = Moment::new(key, secure_boot);
    let written = atomos_tpm::vault::seal(&mut tpm, &parent, &moment, secret, &places)?;
    let mut whole = 0;
    for (place, result) in &written.places {
        match result {
            Ok(()) => {
                whole += 1;
                say(
                    Priority::Info,
                    format!("the vault's seal is written on {}", place.display()),
                );
            }
            Err(why) => say(
                Priority::Warning,
                format!(
                    "the vault's seal could not be written on {}: {}",
                    place.display(),
                    atomos_error::said(why)
                ),
            ),
        }
    }
    if whole == 0 {
        return Err(Failure::Nowhere(places.len()));
    }
    say(Priority::Info, atomos_test_world::SETUP_SEALED.to_owned());
    Ok(())
}

/// The first word of `atomos-test-setup nv <count>`, as the test's layer
/// writes it.
pub const NV: &str = atomos_test_world::SETUP_NV;

/// The word after [`NV`] that lowers the record.
pub const LOWER: &str = atomos_test_world::SETUP_NV_LOWER;

/// The word after [`NV`] that writes back what [`LOWER`] kept.
pub const RESTORE: &str = atomos_test_world::SETUP_NV_RESTORE;

/// The word after [`NV`] that sets another program's index at the handle
/// of one of atomos's.
pub const FOREIGN: &str = atomos_test_world::SETUP_NV_FOREIGN;

/// The word after [`NV`] that puts back the index of atomos's [`FOREIGN`]
/// took the place of.
pub const OWN: &str = atomos_test_world::SETUP_NV_OWN;

/// `atomos-test-setup nv <count>`: atomos's NV indices laid in the TPM on
/// `device` as Setup lays them ([`atomos_tpm::nv::lay`]), the minimum
/// counted to `count`, where the TPM holds no index at any of atomos's
/// handles; said.
fn provisioned(
    device: Device,
    count: &str,
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    let installed: u64 = count
        .parse()
        .map_err(|_| Failure::Count(count.to_owned()))?;
    // Setup installs once, and the machine's TPM is what says it was: an
    // index at the handle of any of atomos's -- in whatever state, or
    // another program's -- is an installation's, and a later start lays
    // nothing over it, so that an index a test took away stays missing, as
    // nothing at run time defines one (decision 0094 as amended
    // 2026-12-26).
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    for index in NvIndex::ALL {
        if tpm
            .nv_found(index.handle())
            .map_err(atomos_tpm::Error::from)?
            .is_some()
        {
            say(
                Priority::Info,
                format!(
                    "the TPM holds an index at the handle of {index}: the machine is installed \
                     already, and nothing is laid again"
                ),
            );
            return Ok(());
        }
    }
    drop(tpm);
    let done = atomos_tpm::nv::lay(device, installed, &atomos_monotonic::Monotonic)?;
    say(
        Priority::Info,
        format!(
            "atomos's NV indices are defined as Setup defines them: the minimum counted to {}, \
             the record of the last version marked good at {}",
            done.minimum, done.proven
        ),
    );
    Ok(())
}

/// The TPM on `device`, its storage parent, and the PCR 7 of this start:
/// the TPM answers one value for the one PCR asked, or refuses.
fn opened(device: Device) -> Result<(Tpm, atomos_tpm::parent::StorageParent, [u8; 32]), Failure> {
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    let parent = atomos_tpm::parent::take(&mut tpm)?;
    let pcr_7 = tpm.pcrs(&[7]).map_err(atomos_tpm::Error::from)?;
    let pcr_7 = pcr_7.into_iter().next().ok_or(Failure::Pcr7)?;
    Ok((tpm, parent, pcr_7))
}

/// `count` written into the record of the last version marked good under
/// its write policy, PCR 7 of this start.
fn written(
    (tpm, parent, pcr_7): &mut (Tpm, atomos_tpm::parent::StorageParent, [u8; 32]),
    count: u64,
) -> Result<(), Failure> {
    atomos_tpm::nv::write(
        tpm,
        parent,
        Record::Proven,
        &atomos_tpm::nv::proven_policy(pcr_7),
        &NvWriter::Policy(&atomos_tpm::nv::proven_by_the_machine()),
        count,
    )?;
    Ok(())
}

/// `atomos-test-setup nv lower <kept>`: the record of the last version
/// marked good, where it is written, kept in `kept` and lowered by one;
/// where it is not written, nothing kept and nothing lowered; said.
fn lowered(
    device: Device,
    kept: &Path,
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    let mut opened = opened(device)?;
    let policy = atomos_tpm::nv::proven_policy(&opened.2);
    let count = match atomos_tpm::nv::held(&mut opened.0, &opened.1, NvIndex::Proven, &policy)? {
        Held::Written(count) => count,
        Held::Unwritten => {
            say(
                Priority::Info,
                format!("{} is not written: nothing lowered", NvIndex::Proven),
            );
            return Ok(());
        }
        Held::Absent => return Err(Failure::Record("not defined")),
        Held::Unbound => return Err(Failure::Record("written under another policy")),
    };
    std::fs::write(kept, count.to_be_bytes()).map_err(|why| Failure::Unkept {
        path: kept.to_path_buf(),
        why: atomos_error::said(&why),
    })?;
    let lower = count.saturating_sub(1);
    written(&mut opened, lower)?;
    say(
        Priority::Info,
        format!("{} is lowered from {count} to {lower}", NvIndex::Proven),
    );
    Ok(())
}

/// `atomos-test-setup nv restore <kept>`: the count [`lowered`] kept in
/// `kept` written back into the record; said.
fn restored(
    device: Device,
    kept: &Path,
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    let bytes = read(kept, 9)?;
    let count = <[u8; 8]>::try_from(bytes.as_slice())
        .map(u64::from_be_bytes)
        .map_err(|_| Failure::Kept {
            path: kept.to_path_buf(),
            bytes: bytes.len(),
        })?;
    let mut opened = opened(device)?;
    written(&mut opened, count)?;
    say(
        Priority::Info,
        format!("{} is written back to {count}", NvIndex::Proven),
    );
    Ok(())
}

/// `atomos-test-setup nv foreign <kept>`: another program's index -- of
/// sixteen bytes, written by its own authorization, as no index of
/// atomos's is -- defined at the handle of the ledger's anchor where it was
/// never counted, which the brake's unit reads first, or else of the
/// record of the count it was begun at beside it, which it reads next;
/// atomos's index taken away first, and which it was and what it held kept
/// in `kept`, a line: its handle, and the count it held where written.
/// Said. A test machine's owner authorization is empty, as Setup's
/// stand-in sets none.
fn foreign(
    device: Device,
    kept: &Path,
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    let (mut tpm, parent, _) = opened(device)?;
    let held = |tpm: &mut Tpm, index| atomos_tpm::nv::held(tpm, &parent, index, &[]);
    let (index, written) = match held(&mut tpm, NvIndex::LedgerAnchor)? {
        Held::Unwritten => (NvIndex::LedgerAnchor, None),
        Held::Written(_) => match held(&mut tpm, NvIndex::AnchorBegun)? {
            Held::Written(first) => (NvIndex::AnchorBegun, Some(first)),
            Held::Unwritten => (NvIndex::AnchorBegun, None),
            Held::Absent | Held::Unbound => {
                return Err(atomos_tpm::Error::Missing(NvIndex::AnchorBegun).into());
            }
        },
        Held::Absent | Held::Unbound => {
            return Err(atomos_tpm::Error::Missing(NvIndex::LedgerAnchor).into());
        }
    };
    let line = written.map_or_else(
        || format!("{:#010x}\n", index.handle()),
        |count| format!("{:#010x} {count}\n", index.handle()),
    );
    std::fs::write(kept, line).map_err(|why| Failure::Unkept {
        path: kept.to_path_buf(),
        why: atomos_error::said(&why),
    })?;
    tpm.nv_undefine(
        parent.handle(),
        index.handle(),
        &index.name(&[], written.is_some()),
    )
    .map_err(atomos_tpm::Error::from)?;
    tpm.nv_define(parent.handle(), &another_s(index).marshalled())
        .map_err(atomos_tpm::Error::from)?;
    say(
        Priority::Info,
        format!("another program's index is defined at the handle of {index}"),
    );
    Ok(())
}

/// The index [`foreign`] defines at the handle of `index`: of sixteen
/// bytes, read and written by its own authorization -- no index of atomos's
/// is of that shape.
fn another_s(index: NvIndex) -> atomos_tpm_model::NvPublic {
    use atomos_tpm_model::{SHA256, attribute};
    atomos_tpm_model::NvPublic {
        handle: index.handle(),
        name_algorithm: SHA256,
        attributes: attribute::AUTHWRITE | attribute::AUTHREAD | attribute::NO_DA,
        policy: Vec::new(),
        size: 16,
    }
}

/// `atomos-test-setup nv own <kept>`: the index [`foreign`] set at the
/// handle `kept` names -- refused unless it is there as it was set, never
/// written, so that what refused it is seen to have left it as it is --
/// taken away, and atomos's defined there again as Setup defines it,
/// written with the count `kept` says it held; said.
fn own(device: Device, kept: &Path, say: &mut dyn FnMut(Priority, String)) -> Result<(), Failure> {
    let text = String::from_utf8_lossy(&read(kept, 64)?).into_owned();
    let unnamed = || Failure::Unnamed {
        path: kept.to_path_buf(),
        said: text.clone(),
    };
    let mut words = text.split_whitespace();
    let index = words
        .next()
        .and_then(|handle| u32::from_str_radix(handle.trim_start_matches("0x"), 16).ok())
        .and_then(NvIndex::at)
        .ok_or_else(unnamed)?;
    // A count is kept of the record of the anchor's begin alone: anything
    // else refused before the TPM is asked.
    let written = match (index, words.next().map(str::parse::<u64>)) {
        (_, None) => None,
        (NvIndex::AnchorBegun, Some(Ok(count))) => Some(count),
        _ => return Err(unnamed()),
    };
    let (mut tpm, parent, _) = opened(device)?;
    let set = another_s(index).name();
    let found = tpm
        .nv_found(index.handle())
        .map_err(atomos_tpm::Error::from)?;
    if found.as_ref().map(|found| found.name.as_slice()) != Some(set.as_slice()) {
        return Err(Failure::Touched(index));
    }
    tpm.nv_undefine(parent.handle(), index.handle(), &set)
        .map_err(atomos_tpm::Error::from)?;
    atomos_tpm::nv::define(&mut tpm, &parent, index, &[])?;
    if let Some(count) = written {
        atomos_tpm::nv::write(
            &mut tpm,
            &parent,
            Record::AnchorBegun,
            &[],
            &NvWriter::Own,
            count,
        )?;
    }
    say(
        Priority::Info,
        format!("{index} is defined again as atomos Setup defines it"),
    );
    Ok(())
}

/// What the program ends with once it ran to `sealed`: success where the
/// seal holds; failure where it does not, the [`Failure`] said to `say` at
/// the error level first.
pub fn ended(sealed: Result<(), Failure>, say: &mut dyn FnMut(Priority, String)) -> ExitCode {
    match sealed {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            say(Priority::Error, atomos_error::said(&failure));
            ExitCode::FAILURE
        }
    }
}

/// The file at `path`, `most` bytes at most.
fn read(path: &Path, most: u64) -> Result<Vec<u8>, Failure> {
    let unread = |why: std::io::Error| Failure::Unread {
        path: path.to_path_buf(),
        why: atomos_error::said(&why),
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(unread)?
        .take(most)
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    Ok(bytes)
}
