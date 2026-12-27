// SPDX-License-Identifier: Apache-2.0

//! What the crate's software-TPM tests share: the TPM opened as a program
//! of the crate opens it, an image's PCR-policy key made for the run, and
//! the TPM's refusal of a policy.

use std::path::Path;

use atomos_cryptography::tpm::{self, Device, Tpm};
use atomos_testkit::tpm::{Emulator, PolicyKey as PolicyKeyFile};
use atomos_tpm::Error;
use atomos_tpm::policy::{PolicyKey, policy_pcr};

/// An image's PCR-policy key, made for the run.
pub(crate) struct ImageKey(pub(crate) PolicyKeyFile);

impl ImageKey {
    /// A key made in `directory` under `name`.
    pub(crate) fn made(directory: &Path, name: &str) -> Self {
        Self(PolicyKeyFile::made(directory, name))
    }

    /// The public half, as the crate reads it.
    pub(crate) fn key(&self) -> PolicyKey {
        PolicyKey::read(&std::fs::read(self.0.public()).expect("read")).expect("a policy key")
    }

    /// PCR 11 at `value` approved under `reference` -- empty, as the build
    /// and `systemd-measure` sign -- written as `.pcrsig` is.
    pub(crate) fn signed(&self, value: &[u8; 32], reference: &[u8], directory: &Path) -> Vec<u8> {
        self.0.signed_under(
            &policy_pcr(&[0u8; 32], &[11], &[*value]),
            reference,
            &self.key().fingerprint(),
            directory,
        )
    }
}

/// The TPM of `emulator`, opened as a program of the crate opens it.
pub(crate) fn opened(emulator: &Emulator) -> Tpm {
    Tpm::open(Device::Emulator {
        port: emulator.port(),
    })
    .expect("the TPM answers")
}

/// The answer the TPM refused a policy with, or a panic naming what came.
pub(crate) fn refused_by_the_tpm(result: Result<Vec<u8>, Error>) -> String {
    match result {
        Err(Error::Tpm(tpm::Error::PolicyRefused(why))) => why,
        other => panic!("the TPM was to refuse the policy: {other:?}"),
    }
}

/// One command or answer read whole from `stream`: its header of ten
/// bytes, the size in it, the rest; nothing where the stream ended.
pub(crate) fn message(stream: &mut impl std::io::Read) -> Option<Vec<u8>> {
    let mut whole = vec![0; 10];
    stream.read_exact(&mut whole).ok()?;
    let size =
        usize::try_from(u32::from_be_bytes([whole[2], whole[3], whole[4], whole[5]])).ok()?;
    whole.resize(size.max(10), 0);
    stream.read_exact(&mut whole[10..]).ok()?;
    Some(whole)
}
