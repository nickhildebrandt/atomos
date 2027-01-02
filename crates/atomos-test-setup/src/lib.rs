// SPDX-License-Identifier: Apache-2.0

//! `atomos test`'s stand-in for atomos Setup (roadmap M8.24) on a machine
//! whose vault opens at boot (decision 0258 as amended 2026-12-23,
//! D-20261223-0242, D-20261224-0120): what Setup's installation does with
//! the vault's key, done once at the first start of a test machine, which
//! then starts again as Setup's installation ends.
//!
//! It installs the device's vault through `atomos-tpm`'s one way
//! ([`atomos_tpm::device`], D-20261224-0120), whichever way the vault
//! opens: the image's vault opened once with the unlock key the test hands
//! it, as the administrators hand Setup what opens it; the device's own key
//! made from the kernel's generator and the TPM's; the vault's master key
//! wrapped under it and the key escrowed to the project's recovery key the
//! image carries -- where it carries none, said loudly, and escrowed
//! nowhere -- on each ESP's place it is named; and last, where the TPM
//! opens the vault, the key sealed under the moment of the next start --
//! the image's PCR-policy key for PCR 11, PCR 12 at noughts, and PCR 7 as
//! the next start holds it, which for a test machine that enrols nothing
//! is the value it holds now --, or, where a passphrase opens it, typed or
//! handed over by the hypervisor, the key wrapped under the image's key
//! that passphrase gives. It never installs in an image that ships: it is
//! laid in the test's layer alone, and the program that installs is atomos
//! Setup's. Everything after it is the machine's own: the keyring opening
//! the seal, or the key wrap with the passphrase, at every start, and the
//! first start writing nothing.
//!
//! Its words: `atomos-test-setup tpm <image key> <vault> <recovery key>
//! <policy key> <place>...` and `atomos-test-setup passphrase <image key>
//! <vault> <recovery key> <place>...` -- the way the vault opens, the file
//! systemd handed the image's unlock key in, the vault the image carries,
//! the project's recovery key as the image carries it, where the TPM opens
//! the vault the image's PCR public key as `atomos-init` hands it to
//! systemd, and the seal's place on each ESP.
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
//! nothing at run time defines an index. A lay cut off before its end -- by
//! a restart at the first start, or refused -- that left every index there
//! and the record, which it writes last, never written, it finishes, as
//! Setup's act asked again does.
//!
//! And, for the breaker of the claim `updates:recorded`,
//! `atomos-test-setup nv lower <kept>` and `atomos-test-setup nv restore
//! <kept>`: the record lowered by one, what it held kept in `<kept>`, and
//! written back from there -- each by the record's
//! write policy, as a start of atomos's writes it.
//!
//! And, for the claims of the minimum, `atomos-test-setup nv read
//! <handle>`: the bytes the index at `<handle>` holds, as the TPM answers
//! them, on its standard output -- read beside atomos's own reading of its
//! indices, which the claims judge, never through it.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::tpm::{Device, NvWriter, Tpm};
use atomos_cryptography::tpm_policy::nv::{NvIndex, Record};
use atomos_journal::message::test_setup::{
    TEST_SETUP_ESCROWED_NOWHERE, TEST_SETUP_FAILED, TEST_SETUP_FIRMWARE_DEBUG_MODE,
    TEST_SETUP_FIRMWARE_UNJUDGED, TEST_SETUP_FOREIGN_INDEX, TEST_SETUP_INDEX_RESTORED,
    TEST_SETUP_INDICES_DEFINED, TEST_SETUP_INDICES_FOUND, TEST_SETUP_INSTALLED,
    TEST_SETUP_KEPT_UNWRITTEN, TEST_SETUP_KEPT_WRITTEN, TEST_SETUP_KEY_MADE,
    TEST_SETUP_MACHINE_RECORD_UNWRITTEN, TEST_SETUP_MACHINE_RECORD_WRITTEN,
    TEST_SETUP_RECORD_LOWERED, TEST_SETUP_RECORD_RESTORED, TEST_SETUP_RECORD_UNWRITTEN,
};
use atomos_journal::{Journal, Priority};
use atomos_syscall_process::bounded;
use atomos_tpm::device::{Installed, Kept, Unjudged, firmware_debug_mode, firmware_log};
use atomos_tpm::nv::Held;
use atomos_tpm::policy::{Moment, PolicyKey};
use atomos_vault::{UNLOCK_KEY, UnlockKey};

atomos_error::error! {
    /// Why nothing was sealed, or sealed nowhere.
    #[derive(Debug)]
    pub enum Failure {
        /// The words are not a way and that way's files and at least one
        /// place: `tpm`, the image key's file, the vault's, the recovery key's,
        /// the policy key's; or `passphrase` and the same but the policy key's.
        #[error(
            "it is run as `atomos-test-setup tpm <image key> <vault> <recovery key> <policy key> \
             <place>...`, `atomos-test-setup passphrase <image key> <vault> <recovery key> \
             <place>...`, `atomos-test-setup {NV} <count>`, \
             `atomos-test-setup {NV} {LOWER}|{RESTORE}|{FOREIGN}|{OWN} <kept>` or \
             `atomos-test-setup {NV} {READ} <handle>`, not with {0} words"
        )]
        Words(usize),
        /// The count of `nv` is none.
        #[error("{0:?} is no count of a day: `atomos-test-setup {NV} <count>`")]
        Count(String),
        /// The handle of `nv read` is none: no NV index's handle in
        /// hexadecimal.
        #[error("{0:?} is no NV index's handle: `atomos-test-setup {NV} {READ} 0x01xxxxxx`")]
        Handle(String),
        /// The TPM holds no index at the handle `nv read` was named.
        #[error("the TPM holds no index at {0:#010x}")]
        NoIndex(u32),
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
        /// The image's unlock key is not one.
        #[error("the image's unlock key is {0} bytes, where one is {UNLOCK_KEY}")]
        ImageKey(usize),
        /// The vault the image carries is not text.
        #[error("the vault the image carries is not text")]
        Vault,
        /// The recovery key the image carries does not read as one.
        #[error("the recovery key at {} is not one key as OpenSSH writes it", .0.display())]
        Recovery(PathBuf),
        /// The device's key was not made, kept or sealed.
        #[error(transparent)]
        Device(#[from] atomos_tpm::device::Failure),
        /// The TPM, the policy key or the seal refused.
        #[error(transparent)]
        Tpm(#[from] atomos_tpm::Error),
        /// The TPM answered no value for PCR 7.
        #[error("the TPM answered no value for PCR 7")]
        Pcr7,
        /// The record of the last version marked good is not one the machine's
        /// branch writes: not defined, or under another policy.
        #[error("{index} is {0}: it is neither lowered nor written back", .0, index = NvIndex::Proven)]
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
}

/// The words that end in the files and places, by the way they name.
enum Way<'a> {
    /// The TPM's: the image's PCR public key, then the places.
    Tpm(&'a String, &'a [String]),
    /// A passphrase's: the places.
    Passphrase(&'a [String]),
}

/// `atomos-test-setup` run with `words` -- its arguments -- on the TPM on
/// `device`: the device's vault installed, its key sealed or wrapped as
/// the way the words name says, each place's outcome said to `journal`,
/// and [`TEST_SETUP_INSTALLED`] said once it holds.
///
/// # Errors
///
/// The [`Failure`] that stopped it.
pub fn run(device: Device, words: &[String], journal: &mut dyn Journal) -> Result<(), Failure> {
    run_seated(
        device,
        words,
        Path::new(atomos_tpm::nv::SEAT_SETTINGS),
        journal,
    )
}

/// As [`run`], the image holding a seat of the sites' agreement group where
/// `seat` is there -- [`atomos_tpm::nv::SEAT_SETTINGS`] on a machine, a
/// test's file in a test.
///
/// # Errors
///
/// As [`run`].
pub fn run_seated(
    device: Device,
    words: &[String],
    seat: &Path,
    journal: &mut dyn Journal,
) -> Result<(), Failure> {
    if let [first, count] = words
        && first == NV
    {
        return provisioned(device, count, seat.exists(), journal);
    }
    if let [first, act, kept] = words
        && first == NV
    {
        if act == READ {
            atomos_output::answer_bytes(&nv_read(device, kept)?);
            return Ok(());
        }
        let kept = Path::new(kept);
        return match act.as_str() {
            LOWER => lowered(device, kept, journal),
            RESTORE => restored(device, kept, journal),
            FOREIGN => foreign(device, kept, journal),
            OWN => own(device, kept, journal),
            _ => Err(Failure::Words(words.len())),
        };
    }
    let (image, carried, recovery, way) = match words {
        [way, image, carried, recovery, key, places @ ..] if way == "tpm" && !places.is_empty() => {
            (image, carried, recovery, Way::Tpm(key, places))
        }
        [way, image, carried, recovery, places @ ..]
            if way == "passphrase" && !places.is_empty() =>
        {
            (image, carried, recovery, Way::Passphrase(places))
        }
        _ => return Err(Failure::Words(words.len())),
    };
    // Wiped once used, as every secret of atomos's is.
    let image = atomos_secret::Bytes::from(read(Path::new(image), UNLOCK_KEY as u64 + 1)?);
    let image = UnlockKey::unsealed(image.expose_secret())
        .map_err(|_| Failure::ImageKey(image.expose_secret().len()))?;
    let carried =
        String::from_utf8(read(Path::new(carried), 16 << 20)?).map_err(|_| Failure::Vault)?;
    let recipients = recovered(Path::new(recovery))?;
    let (kept, places) = match way {
        Way::Tpm(key, places) => {
            let key = PolicyKey::read(&read(Path::new(key), 64 << 10)?)?;
            (Some(key), places)
        }
        Way::Passphrase(places) => (None, places),
    };
    let places: Vec<PathBuf> = places.iter().map(PathBuf::from).collect();
    // The next start's PCR 7: a test machine enrols nothing between.
    let (mut tpm, parent, secure_boot) = opened(device)?;
    let kept = match kept {
        Some(key) => {
            firmware_said(
                journal,
                firmware_debug_mode(firmware_log(device), secure_boot),
            );
            Kept::Sealed(Moment::new(key, secure_boot))
        }
        None => Kept::Wrapped,
    };
    // What keeps the key, and what it is lost with where nothing escrows
    // it: the TPM's seal, or the key wrap on the disk.
    let (what, lost_with) = match kept {
        Kept::Sealed(_) => ("seal", "TPM"),
        Kept::Wrapped => ("key wrap", "disk"),
    };
    let begun = atomos_tpm::device::begin(
        &mut tpm,
        &parent,
        (&carried, image),
        &recipients,
        (&places, kept),
    )?;
    let installed = begun.end(&mut tpm, &parent)?;
    installation_said(journal, &installed, (what, lost_with), recovery);
    Ok(())
}

/// What the firmware's event log said of the PCR 7 the seal binds,
/// `debug_mode`, said to `journal` as a warning where the firmware measured
/// its debug mode or the log could not be judged; the seal is made all the
/// same (D-20261223-0423-2).
fn firmware_said(journal: &mut dyn Journal, debug_mode: Result<Option<usize>, Unjudged>) {
    match debug_mode {
        Ok(None) => {}
        Ok(Some(event)) => journal.say(
            Priority::Warning,
            &TEST_SETUP_FIRMWARE_DEBUG_MODE,
            format!(
                "the vault's seal binds a PCR 7 whose event {event} measured the firmware's debug \
                 mode: its debugger could change what the firmware ran"
            ),
        ),
        Err(why) => journal.say(
            Priority::Warning,
            &TEST_SETUP_FIRMWARE_UNJUDGED,
            format!(
                "whether the vault's seal binds the firmware's debug mode is not known: {}",
                atomos_error::said(&why)
            ),
        ),
    }
}

/// What the installation `installed` did with the device's key, said to
/// `journal` as Setup says it: each place's outcome for `what` keeps the
/// key there, the key escrowed nowhere where the image carries no recovery
/// key at `recovery` -- lost then with its `lost_with` --, the key's
/// fingerprint, and the vault installed.
fn installation_said(
    journal: &mut dyn Journal,
    installed: &Installed,
    (what, lost_with): (&str, &str),
    recovery: &str,
) {
    for (place, result) in &installed.places {
        match result {
            Ok(()) => journal.say(
                Priority::Info,
                &TEST_SETUP_KEPT_WRITTEN,
                format!("the vault's {what} is written on {}", place.display()),
            ),
            Err(why) => journal.say(
                Priority::Warning,
                &TEST_SETUP_KEPT_UNWRITTEN,
                format!(
                    "the vault's {what} could not be written on {}: {}",
                    place.display(),
                    atomos_error::said(why)
                ),
            ),
        }
    }
    match &installed.record {
        Ok(written) => {
            for (esp, taken) in &written.esps {
                match taken {
                    Ok(region) => journal.say(
                        Priority::Info,
                        &TEST_SETUP_MACHINE_RECORD_WRITTEN,
                        format!(
                            "the machine record is begun on {esp}, {region}, generation {}",
                            written.generation
                        ),
                    ),
                    Err(why) => machine_record_unwritten(
                        journal,
                        format!(
                            "the machine record is not begun on {esp}: {}",
                            atomos_error::said(why)
                        ),
                    ),
                }
            }
        }
        Err(why) => machine_record_unwritten(
            journal,
            format!(
                "the machine record is not begun: {}",
                atomos_error::said(why)
            ),
        ),
    }
    if !installed.escrowed {
        journal.say(
            Priority::Warning,
            &TEST_SETUP_ESCROWED_NOWHERE,
            format!(
                "the image carries no recovery key at {recovery}: the device's key is escrowed \
                 nowhere, and is lost with its {lost_with}"
            ),
        );
    }
    journal.say(
        Priority::Info,
        &TEST_SETUP_KEY_MADE,
        format!(
            "{}{}",
            atomos_test_world::DEVICE_KEY_MADE,
            installed.fingerprint
        ),
    );
    journal.say(
        Priority::Info,
        &TEST_SETUP_INSTALLED,
        "the device's vault is installed, as atomos Setup installs it",
    );
}

/// Says to `journal`, as a warning, that the machine record is not begun,
/// `text` where and why: the one place its message is said (C-WARNINGS-2),
/// from the line that calls it.
#[track_caller]
fn machine_record_unwritten(journal: &mut dyn Journal, text: impl std::fmt::Display) {
    journal.say(
        Priority::Warning,
        &TEST_SETUP_MACHINE_RECORD_UNWRITTEN,
        text,
    );
}

/// The first word of `atomos-test-setup nv <count>`, as the test's layer
/// writes it.
pub const NV: &str = atomos_test_world::SETUP_NV;

/// The word after [`NV`] that lowers the record.
pub const LOWER: &str = atomos_test_world::SETUP_NV_LOWER;

/// The word after [`NV`] that reads an index's bytes.
pub const READ: &str = atomos_test_world::SETUP_NV_READ;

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
/// handles -- or finished where a lay cut off before its end left them
/// ([`cut_off`]); said. The sites' agreement member's two beside them
/// where the image holds a seat (`seated`).
fn provisioned(
    device: Device,
    count: &str,
    seated: bool,
    journal: &mut dyn Journal,
) -> Result<(), Failure> {
    let installed: u64 = count
        .parse()
        .map_err(|_| Failure::Count(count.to_owned()))?;
    // Setup installs once, and the machine's TPM is what says it was: an
    // index at the handle of any of atomos's -- in whatever state, or
    // another program's -- is an installation's, and a later start lays
    // nothing over it, so that an index a test took away stays missing, as
    // nothing at run time defines one (decision 0094 as amended
    // 2026-12-26). But for the one state only a lay cut off leaves.
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    let mut found = Vec::new();
    for index in NvIndex::ALL {
        if tpm
            .nv_found(index)
            .map_err(atomos_tpm::Error::from)?
            .is_some()
        {
            found.push(index);
        }
    }
    drop(tpm);
    let finished = match found.first() {
        None => false,
        Some(_) if found.len() == NvIndex::ALL.len() && cut_off(device)? => true,
        Some(index) => {
            journal.say(
                Priority::Info,
                &TEST_SETUP_INDICES_FOUND,
                format!(
                    "the TPM holds an index at the handle of {index}: the machine is installed \
                     already, and nothing is laid again"
                ),
            );
            return Ok(());
        }
    };
    let done = atomos_tpm::nv::lay(device, installed, &atomos_monotonic::Monotonic)?;
    // The sites' agreement member's two, on a machine whose image holds a
    // seat alone (simpler-r55 E1).
    if seated {
        atomos_tpm::nv::seat(device)?;
    }
    journal.say(
        Priority::Info,
        &TEST_SETUP_INDICES_DEFINED,
        format!(
            "atomos's NV indices are defined as Setup defines them{}: the minimum counted to \
             {}, the record of the last version marked good at {}{}",
            if finished {
                ", a lay cut off before its end finished"
            } else {
                ""
            },
            done.minimum,
            done.proven,
            if seated {
                ", and the sites' agreement member's two for the image's seat"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

/// Whether atomos's indices on the TPM on `device`, every one of them
/// there, are as a lay cut off after its definitions leaves them -- the
/// stand-in is stopped by `SIGKILL` alone, which a restart at the first
/// start sends while it counts the minimum; or the TPM refused the record's
/// write, as one whose PCRs were measured into during every session it was
/// asked in does -- and so are finished as
/// Setup's own act, asked again, finishes them
/// ([`atomos_tpm::nv::provision`]: it reads before it writes): the record
/// of the last version marked good never written, which the lay writes
/// last. No installation leaves it so, and no test: a record a test lowers
/// or writes elsewhere is written, and one it takes away is missing. The
/// minimum's count says nothing of a cut: a later image's stand-in is given
/// its own, later day.
fn cut_off(device: Device) -> Result<bool, Failure> {
    let (mut tpm, parent, pcr_7) = opened(device)?;
    let policy = atomos_tpm::nv::proven_policy(&pcr_7);
    match atomos_tpm::nv::held(&mut tpm, &parent, NvIndex::Proven, &policy) {
        Ok(held) => Ok(held == Held::Unwritten),
        // Another program's index: an installation's all the same.
        Err(atomos_tpm::Error::Foreign { .. }) => Ok(false),
        Err(error) => Err(Failure::from(error)),
    }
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
/// its write policy, PCR 7 of this start: the one write of it Setup's act
/// and the machine's make ([`atomos_tpm::nv::proven_written`]).
fn written(
    (tpm, parent, pcr_7): &mut (Tpm, atomos_tpm::parent::StorageParent, [u8; 32]),
    count: u64,
) -> Result<(), Failure> {
    atomos_tpm::nv::proven_written(tpm, parent, pcr_7, count)?;
    Ok(())
}

/// `atomos-test-setup nv read <handle>`: the bytes the NV index at `handle`
/// -- hexadecimal, `0x` first -- holds, its whole data area, read from the
/// TPM on `device` by the index's own empty authorization value in a
/// session salted by the storage parent and held to the Name the TPM
/// answers for the index first (`atomos_cryptography::tpm`'s `nv_found` for
/// an index of atomos's, `nv_makers` for any other, and `nv_contents`), as
/// the TPM answered them, which the program answers on standard output:
/// what the claims of the minimum hold to the version that runs, read
/// beside atomos's own reading of its indices (`atomos_tpm::nv::held`) and
/// never through it, so that a fault in that reading is no fault of the
/// claim's.
///
/// # Errors
///
/// [`Failure::Handle`] for no handle; [`Failure::NoIndex`] where the TPM
/// holds no index there; [`Failure::Tpm`] where it refused, as for an index
/// never written, or the binding did, as for a handle of the owner's range
/// that is no index of atomos's.
pub fn nv_read(device: Device, handle: &str) -> Result<Vec<u8>, Failure> {
    let index = handle
        .strip_prefix("0x")
        .and_then(|digits| u32::from_str_radix(digits, 16).ok())
        .ok_or_else(|| Failure::Handle(handle.to_owned()))?;
    let (mut tpm, parent, _) = opened(device)?;
    // atomos's own by its `NvIndex`, any other where its maker defined it.
    let found = match NvIndex::at(index) {
        Some(atomos_s) => tpm.nv_found(atomos_s),
        None => tpm.nv_makers(index),
    }
    .map_err(atomos_tpm::Error::from)?
    .ok_or(Failure::NoIndex(index))?;
    let contents = tpm
        .nv_contents(parent.handle(), index, &found)
        .map_err(atomos_tpm::Error::from)?;
    Ok(contents)
}

/// `atomos-test-setup nv lower <kept>`: the record of the last version
/// marked good, where it is written, kept in `kept` and lowered by one;
/// where it is not written, nothing kept and nothing lowered; said.
fn lowered(device: Device, kept: &Path, journal: &mut dyn Journal) -> Result<(), Failure> {
    let mut opened = opened(device)?;
    let policy = atomos_tpm::nv::proven_policy(&opened.2);
    let count = match atomos_tpm::nv::held(&mut opened.0, &opened.1, NvIndex::Proven, &policy)? {
        Held::Written(count) => count,
        Held::Unwritten => {
            journal.say(
                Priority::Info,
                &TEST_SETUP_RECORD_UNWRITTEN,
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
    journal.say(
        Priority::Info,
        &TEST_SETUP_RECORD_LOWERED,
        format!("{} is lowered from {count} to {lower}", NvIndex::Proven),
    );
    Ok(())
}

/// `atomos-test-setup nv restore <kept>`: the count [`lowered`] kept in
/// `kept` written back into the record; said.
fn restored(device: Device, kept: &Path, journal: &mut dyn Journal) -> Result<(), Failure> {
    let bytes = read(kept, 9)?;
    let count = <[u8; 8]>::try_from(bytes.as_slice())
        .map(u64::from_be_bytes)
        .map_err(|_| Failure::Kept {
            path: kept.to_path_buf(),
            bytes: bytes.len(),
        })?;
    let mut opened = opened(device)?;
    written(&mut opened, count)?;
    journal.say(
        Priority::Info,
        &TEST_SETUP_RECORD_RESTORED,
        format!("{} is written back to {count}", NvIndex::Proven),
    );
    Ok(())
}

/// `atomos-test-setup nv foreign <kept>`: another program's index -- of
/// atomos's attributes and size, under a write policy no index of atomos's
/// has ([`ANOTHER_S`]), so of another Name -- defined at the handle of the
/// ledger's anchor where it was never counted, which the brake's unit
/// reads first, or else of the record of the count it was begun at beside
/// it, which it reads next; atomos's index taken away first, and which it
/// was and what it held kept in `kept`, a line: its handle, and the count
/// it held where written. Said. A test machine's owner authorization is
/// empty, as Setup's stand-in sets none.
fn foreign(device: Device, kept: &Path, journal: &mut dyn Journal) -> Result<(), Failure> {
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
    tpm.nv_undefine(parent.handle(), index, &index.name(&[], written.is_some()))
        .map_err(atomos_tpm::Error::from)?;
    tpm.nv_define(parent.handle(), index, &ANOTHER_S)
        .map_err(atomos_tpm::Error::from)?;
    journal.say(
        Priority::Info,
        &TEST_SETUP_FOREIGN_INDEX,
        format!("another program's index is defined at the handle of {index}"),
    );
    Ok(())
}

/// The write policy the index [`foreign`] defines at the handle of an index
/// of atomos's is defined with: a digest no policy of atomos's is, so that
/// the index, of atomos's attributes and size, has another Name than any
/// atomos defines there (TPM 2.0 Part 1, §16).
const ANOTHER_S: [u8; 32] = [0xa5; 32];

/// `atomos-test-setup nv own <kept>`: the index [`foreign`] set at the
/// handle `kept` names -- refused unless it is there as it was set, never
/// written, so that what refused it is seen to have left it as it is --
/// taken away, and atomos's defined there again as Setup defines it,
/// written with the count `kept` says it held; said.
fn own(device: Device, kept: &Path, journal: &mut dyn Journal) -> Result<(), Failure> {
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
    let set = index.name(&ANOTHER_S, false);
    let found = tpm.nv_found(index).map_err(atomos_tpm::Error::from)?;
    if found.as_ref().map(|found| found.name.as_slice()) != Some(set.as_slice()) {
        return Err(Failure::Touched(index));
    }
    tpm.nv_undefine(parent.handle(), index, &set)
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
    journal.say(
        Priority::Info,
        &TEST_SETUP_INDEX_RESTORED,
        format!("{index} is defined again as atomos Setup defines it"),
    );
    Ok(())
}

/// What the program ends with once it ran to `sealed`: success where the
/// seal holds; failure where it does not, the [`Failure`] said to `journal`
/// at the error level first.
pub fn ended(sealed: Result<(), Failure>, journal: &mut dyn Journal) -> ExitCode {
    match sealed {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            journal.say(
                Priority::Error,
                &TEST_SETUP_FAILED,
                atomos_error::said(&failure),
            );
            ExitCode::FAILURE
        }
    }
}

/// The project's recovery key at `path`, as the image carries it: none where
/// it carries none -- the installation then escrows the device's key
/// nowhere, and says so ([`atomos_tpm::device::Installed::escrowed`]).
fn recovered(path: &Path) -> Result<Vec<atomos_vault::administrator::PublicKey>, Failure> {
    match std::fs::metadata(path) {
        Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        _ => {}
    }
    let text = String::from_utf8(read(path, 64 << 10)?)
        .map_err(|_| Failure::Recovery(path.to_path_buf()))?;
    let key = atomos_vault::administrator::carried(&text)
        .ok_or_else(|| Failure::Recovery(path.to_path_buf()))?;
    Ok(vec![key])
}

/// The file at `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`): refused, never cut, where it holds
/// more than `most` bytes -- the program's [`Failure::Unread`] of it either
/// way, saying what the kernel answered or the bound.
fn read(path: &Path, most: u64) -> Result<Vec<u8>, Failure> {
    bounded::read_file(path, most).map_err(|error| Failure::Unread {
        path: path.to_path_buf(),
        why: atomos_error::said(&std::io::Error::from(error)),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::message::test_setup::{
        TEST_SETUP_FIRMWARE_DEBUG_MODE, TEST_SETUP_FIRMWARE_UNJUDGED,
    };
    use atomos_journal::{Priority, Recording};
    use atomos_tpm::device::Unjudged;

    use super::firmware_said;

    /// Verifies: REQ-TPM-34. Technique: partition. Oracle: specification
    /// (D-20261223-0423-2). The firmware's debug mode in the PCR 7 the seal
    /// binds, and a log that says nothing of it, are each said as a
    /// warning; a firmware without one says nothing.
    #[test]
    fn the_firmware_s_debug_mode_or_a_log_not_judged_is_said_as_a_warning() {
        let mut journal = Recording::default();
        firmware_said(&mut journal, Ok(None));
        assert_eq!(journal.said(), Vec::<&str>::new());
        firmware_said(&mut journal, Ok(Some(14)));
        firmware_said(
            &mut journal,
            Err(Unjudged::Unread {
                path: "/sys/kernel/security/tpm0/binary_bios_measurements".into(),
                why: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            }),
        );
        assert_eq!(
            journal.said(),
            [
                TEST_SETUP_FIRMWARE_DEBUG_MODE.id,
                TEST_SETUP_FIRMWARE_UNJUDGED.id
            ]
        );
        let said: Vec<(Priority, &str)> = journal
            .entries
            .iter()
            .map(|entry| (entry.priority, entry.text.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                (
                    Priority::Warning,
                    "the vault's seal binds a PCR 7 whose event 14 measured the firmware's debug \
                     mode: its debugger could change what the firmware ran"
                ),
                (
                    Priority::Warning,
                    "whether the vault's seal binds the firmware's debug mode is not known: \
                     /sys/kernel/security/tpm0/binary_bios_measurements could not be read: \
                     permission denied"
                ),
            ]
        );
        // The entry's explanation names each way the log is not judged,
        // the firmware's measurement error among them.
        let logged = TEST_SETUP_FIRMWARE_UNJUDGED
            .logged()
            .expect("the message has its text");
        for case in [
            "could not be read",
            "is no event log",
            "is not the record of the PCR 7 the TPM holds",
            "its PCR 7 is not believed",
            "the firmware's measurement error",
            "an SPDM event of no variable of devdb",
        ] {
            assert!(logged.explanation.contains(case), "{case}");
        }
        assert!(logged.remedy.contains("The firmware's measurement error"));
    }

    /// Verifies: REQ-FILE-11. Technique: boundary -- a source without end
    /// read to a bound of 4 bytes. Oracle: specification -- refused as the
    /// file unread, by its path, saying the bound.
    #[test]
    fn a_file_past_its_bound_is_unread_saying_the_bound() {
        let endless = Path::new("/dev/zero");
        let refused = super::read(endless, 4);
        assert!(matches!(
            &refused,
            Err(super::Failure::Unread { path, why })
                if path == endless && why.contains("more than the 4 bytes")
        ));
    }
}
