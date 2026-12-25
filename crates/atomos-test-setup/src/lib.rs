// SPDX-License-Identifier: Apache-2.0

//! `atomos test`'s stand-in for atomos Setup (roadmap M8.24) on a machine
//! whose TPM opens its vault (decision 0258 as amended 2026-12-23,
//! D-20261223-0242): what Setup's installation does with the vault's seal,
//! done once at the first start of a test machine, which then starts again
//! as Setup's installation ends.
//!
//! It installs the device's vault through `atomos-tpm`'s one way
//! ([`atomos_tpm::device`], D-20261224-0120): the image's vault opened
//! once with the unlock key the test hands it, as the administrators hand
//! Setup what opens it; the device's own key made from the kernel's
//! generator and the TPM's; the vault's master key wrapped under it and
//! the key escrowed to the project's recovery key the image carries --
//! where it carries none, said loudly, and escrowed nowhere -- on each
//! ESP's place it is named; and the key sealed last, under the moment of
//! the next start -- the image's PCR-policy key for PCR 11, PCR 12 at
//! noughts, and PCR 7 as the next start holds it, which for a test machine
//! that enrols nothing is the value it holds now. It never installs in an
//! image that ships: it is laid in the test's layer alone, and the program
//! that installs is atomos Setup's. Everything after it is the machine's
//! own: the keyring opens the seal at every start, and the first start
//! writes nothing.
//!
//! Its words: `atomos-test-setup <image key> <vault> <recovery key> <policy
//! key> <place>...` -- the file systemd handed the image's unlock key in,
//! the vault the image carries, the project's recovery key as the image
//! carries it, the image's PCR public key as `atomos-init` hands it to
//! systemd, and the seal's place on each ESP.

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::tpm::{Device, Tpm};
use atomos_journal::Priority;
use atomos_tpm::policy::{Moment, PolicyKey};
use atomos_vault::{UNLOCK_KEY, UnlockKey};

/// Why nothing was sealed, or sealed nowhere.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The words are not the image key's file, the vault's, the recovery
    /// key's, the policy key's and at least one place.
    #[error(
        "it is run as `atomos-test-setup <image key> <vault> <recovery key> <policy key> \
         <place>...`, not with {0} words"
    )]
    Words(usize),
    /// A file it was named could not be read.
    #[error("{} could not be read: {why}", path.display())]
    Unread {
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
}

/// `atomos-test-setup` run with `words` -- its arguments -- on the TPM on
/// `device`: the device's vault installed and its key sealed, each place's
/// outcome said to `say`, and [`atomos_test_world::SETUP_SEALED`] said once
/// it holds.
///
/// # Errors
///
/// The [`Failure`] that stopped it.
pub fn run(
    device: Device,
    words: &[String],
    say: &mut dyn FnMut(Priority, String),
) -> Result<(), Failure> {
    let [image, carried, recovery, key, places @ ..] = words else {
        return Err(Failure::Words(words.len()));
    };
    if places.is_empty() {
        return Err(Failure::Words(words.len()));
    }
    // Wiped once used, as every secret of atomos's is.
    let image = atomos_secret::Bytes::from(read(Path::new(image), UNLOCK_KEY as u64 + 1)?);
    let image = UnlockKey::unsealed(image.expose_secret())
        .map_err(|_| Failure::ImageKey(image.expose_secret().len()))?;
    let carried =
        String::from_utf8(read(Path::new(carried), 16 << 20)?).map_err(|_| Failure::Vault)?;
    let recipients = recovered(Path::new(recovery))?;
    let key = PolicyKey::read(&read(Path::new(key), 64 << 10)?)?;
    let places: Vec<PathBuf> = places.iter().map(PathBuf::from).collect();
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    let parent = atomos_tpm::parent::take(&mut tpm)?;
    // The next start's PCR 7: a test machine enrols nothing between. The
    // TPM answers one value for the one PCR asked, or refuses.
    let pcr_7 = tpm.pcrs(&[7]).map_err(atomos_tpm::Error::from)?;
    let secure_boot = pcr_7.into_iter().next().ok_or(Failure::Pcr7)?;
    let moment = Moment::new(key, secure_boot);
    let begun =
        atomos_tpm::device::begin(&mut tpm, &parent, (&carried, image), &recipients, &places)?;
    let installed = begun.seal(&mut tpm, &parent, &moment)?;
    for (place, result) in &installed.places {
        match result {
            Ok(()) => say(
                Priority::Info,
                format!("the vault's seal is written on {}", place.display()),
            ),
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
    // What the installation says it did with the key, as Setup says it.
    if !installed.escrowed {
        say(
            Priority::Warning,
            format!(
                "the image carries no recovery key at {recovery}: the device's key is escrowed \
                 nowhere, and is lost with its TPM"
            ),
        );
    }
    say(
        Priority::Info,
        format!(
            "{}{}",
            atomos_test_world::DEVICE_KEY_MADE,
            installed.fingerprint
        ),
    );
    say(Priority::Info, atomos_test_world::SETUP_SEALED.to_owned());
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
