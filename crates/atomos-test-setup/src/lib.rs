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

#![forbid(unsafe_code)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_cryptography::tpm::{Device, LARGEST_SECRET, Tpm};
use atomos_journal::Priority;
use atomos_tpm::policy::{Moment, PolicyKey};

/// Why nothing was sealed, or sealed nowhere.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The words are not a secret's file, a key's and at least one place.
    #[error(
        "it is run as `atomos-test-setup <secret> <policy key> <place>...`, not with {0} words"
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
    let mut tpm = Tpm::open(device).map_err(atomos_tpm::Error::from)?;
    let parent = atomos_tpm::parent::take(&mut tpm)?;
    // The next start's PCR 7: a test machine enrols nothing between. The
    // TPM answers one value for the one PCR asked, or refuses.
    let pcr_7 = tpm.pcrs(&[7]).map_err(atomos_tpm::Error::from)?;
    let secure_boot = pcr_7.into_iter().next().ok_or(Failure::Pcr7)?;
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
