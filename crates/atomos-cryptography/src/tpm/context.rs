// SPDX-License-Identifier: Apache-2.0

//! The context: which TPM is asked, and the sessions its commands run in.

use std::str::FromStr as _;

use tss_esapi::attributes::SessionAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::handles::{KeyHandle, ObjectHandle, PersistentTpmHandle, SessionHandle, TpmHandle};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{PcrSelectionListBuilder, PcrSlot, SymmetricDefinition};
use tss_esapi::tcti_ldr::{DeviceConfig, NetworkTPMConfig, TctiNameConf};

use super::{Error, refused};

/// Which TPM is asked. Never taken from the environment: a program says
/// which, and a machine's program says [`Device::Kernel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// The kernel's resource manager in front of the machine's TPM,
    /// `/dev/tpmrm0`: what every program of an image asks.
    Kernel,
    /// `swtpm` serving on the loopback address at `port`, its control
    /// channel at the next: what a test asks, a TPM of its own.
    Emulator {
        /// The port its commands are sent to.
        port: u16,
    },
}

impl Device {
    /// The path of the kernel's resource manager.
    pub const KERNEL: &'static str = "/dev/tpmrm0";

    /// The stack's name for it.
    fn configuration(self) -> Result<TctiNameConf, tss_esapi::Error> {
        Ok(match self {
            Self::Kernel => TctiNameConf::Device(DeviceConfig::from_str(Self::KERNEL)?),
            Self::Emulator { port } => TctiNameConf::Swtpm(NetworkTPMConfig::from_str(&format!(
                "host=127.0.0.1,port={port}"
            ))?),
        })
    }
}

impl std::fmt::Display for Device {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel => out.write_str(Self::KERNEL),
            Self::Emulator { port } => write!(out, "the emulator on 127.0.0.1:{port}"),
        }
    }
}

/// A TPM, asked through one context. Commands are answered in the order
/// they are sent; a `Tpm` is one process's, never shared between threads.
pub struct Tpm {
    /// The binding's context.
    pub(super) context: tss_esapi::Context,
}

impl std::fmt::Debug for Tpm {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("Tpm")
    }
}

impl Tpm {
    /// The TPM on `device`.
    ///
    /// # Errors
    ///
    /// [`Error::Unreached`] where the stack cannot reach it: no such device,
    /// no permission, or no TPM answering there.
    pub fn open(device: Device) -> Result<Self, Error> {
        let unreached = |why: tss_esapi::Error| Error::Unreached {
            device: device.to_string(),
            why: why.to_string(),
        };
        let configuration = device.configuration().map_err(unreached)?;
        let context = tss_esapi::Context::new(configuration).map_err(unreached)?;
        Ok(Self { context })
    }

    /// What `pcrs` hold in the SHA-256 bank, in the order asked.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a PCR beyond 23; [`Error::Refused`] where the
    /// TPM did not answer them all.
    pub fn pcrs(&mut self, pcrs: &[u8]) -> Result<Vec<[u8; 32]>, Error> {
        let mut values = Vec::with_capacity(pcrs.len());
        // One PCR a command: the TPM answers in its own order, at most
        // eight digests at once.
        for &pcr in pcrs {
            let selection = PcrSelectionListBuilder::new()
                .with_selection(HashingAlgorithm::Sha256, &[slot(pcr)?])
                .build()
                .map_err(|why| refused("TPM2_PCR_Read", why))?;
            let (_, _, digests) = self
                .context
                .execute_without_session(|context| context.pcr_read(selection))
                .map_err(|why| refused("TPM2_PCR_Read", why))?;
            let value = digests
                .value()
                .first()
                .and_then(|digest| <[u8; 32]>::try_from(digest.value()).ok())
                .ok_or_else(|| Error::Refused {
                    command: "TPM2_PCR_Read",
                    answer: format!("no SHA-256 value for PCR {pcr}: is the bank active?"),
                })?;
            values.push(value);
        }
        Ok(values)
    }

    /// The object kept at the persistent `handle`, as a key handle of this
    /// context.
    pub(super) fn kept(&mut self, handle: u32) -> Result<KeyHandle, Error> {
        let persistent = PersistentTpmHandle::new(handle).map_err(|_| {
            Error::Unfit(format!(
                "{handle:#010x} is no persistent handle (0x81000000 to 0x81ffffff)"
            ))
        })?;
        let object = self
            .context
            .tr_from_tpm_public(TpmHandle::Persistent(persistent))
            .map_err(|why| match why {
                tss_esapi::Error::Tss2Error(code)
                    if code.kind()
                        == Some(
                            tss_esapi::constants::response_code::Tss2ResponseCodeKind::Handle,
                        ) =>
                {
                    Error::Empty(handle)
                }
                other => refused("TPM2_ReadPublic", other),
            })?;
        Ok(KeyHandle::from(object))
    }

    /// A session of `kind` salted by `parent`'s public key and bound to it,
    /// its parameters encrypted both ways.
    pub(super) fn session(
        &mut self,
        parent: KeyHandle,
        kind: SessionType,
    ) -> Result<AuthSession, Error> {
        let session = self
            .context
            .start_auth_session(
                Some(parent),
                Some(ObjectHandle::from(parent)),
                None,
                kind,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(|why| refused("TPM2_StartAuthSession", why))?
            .ok_or_else(|| Error::Refused {
                command: "TPM2_StartAuthSession",
                answer: "no session was started".to_owned(),
            })?;
        let (attributes, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .build();
        self.context
            .tr_sess_set_attributes(session, attributes, mask)
            .map_err(|why| refused("TPM2_StartAuthSession", why))?;
        Ok(session)
    }

    /// `handle` let go of, a transient object or a session: whatever the
    /// TPM answers, as nothing more can be done with it.
    pub(super) fn flushed(&mut self, handle: ObjectHandle) {
        // A handle the TPM no longer holds needs no flush; nothing to say.
        let _flushed: Result<(), _> = self.context.flush_context(handle);
    }

    /// The TPM's own random number generator's next bytes, [`RANDOM`] asked
    /// (`TPM2_GetRandom`, TPM 2.0 Part 3, §16.1), answered encrypted in a
    /// session salted by the persistent `parent` (TPM 2.0 Part 1, §21):
    /// what they key is secret, and a bus between the TPM and the processor
    /// is no place to show them. A TPM answers at most a digest's length of
    /// its bank, so a SHA-256 TPM answers them all. A source beside the
    /// kernel's, never in place of it: what the bytes are for combines both
    /// (a device's unlock key, D-20261224-0120), so a TPM that answers fewer
    /// adds fewer, and the kernel's stay the floor.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the TPM does not answer.
    pub fn random(&mut self, parent: u32) -> Result<atomos_secret::Bytes, Error> {
        let parent = self.kept(parent)?;
        let session = self.session(parent, SessionType::Hmac)?;
        let drawn = self
            .context
            .execute_with_session(Some(session), |context| context.get_random(RANDOM));
        self.flushed(SessionHandle::from(session).into());
        let drawn = drawn.map_err(|why| refused("TPM2_GetRandom", why))?;
        Ok(atomos_secret::Bytes::from(drawn.value().to_vec()))
    }
}

/// How many bytes [`Tpm::random`] asks for: a SHA-256 digest's length.
pub const RANDOM: usize = 32;

/// PCR `pcr` as the binding selects it.
pub(super) fn slot(pcr: u8) -> Result<PcrSlot, Error> {
    1u32.checked_shl(u32::from(pcr))
        .filter(|_| pcr < crate::tpm_policy::PCRS)
        .and_then(|bit| PcrSlot::try_from(bit).ok())
        .ok_or_else(|| Error::Unfit(format!("PCR {pcr} is beyond the 24 a TPM has")))
}

#[cfg(test)]
mod tests {
    use super::{Device, Tpm, slot};

    /// Verifies: REQ-TPM-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_device_is_said_as_where_it_is_asked() {
        assert_eq!(Device::Kernel.to_string(), "/dev/tpmrm0");
        assert_eq!(
            Device::Emulator { port: 2321 }.to_string(),
            "the emulator on 127.0.0.1:2321"
        );
    }

    /// Verifies: REQ-TPM-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_pcr_is_selected_by_its_bit_and_none_beyond_23_is() {
        assert_eq!(u32::from(slot(0).expect("PCR 0")), 1);
        assert_eq!(u32::from(slot(23).expect("PCR 23")), 1 << 23);
        assert_eq!(
            slot(24).expect_err("PCR 24").to_string(),
            "PCR 24 is beyond the 24 a TPM has"
        );
    }

    /// Verifies: REQ-TPM-6. Technique: partition. Oracle: observation.
    /// The kernel's TPM is opened where this process may open its device,
    /// and is unreached, by its path, where not.
    #[test]
    fn the_kernel_s_tpm_is_reached_exactly_where_its_device_opens() {
        let opens = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(Device::KERNEL)
            .is_ok();
        let said = Tpm::open(Device::Kernel)
            .err()
            .as_ref()
            .map_or_else(String::new, ToString::to_string);
        assert_eq!(said.is_empty(), opens, "{said}");
        assert_eq!(
            said.starts_with("no TPM could be reached on /dev/tpmrm0 ("),
            !opens,
            "{said}"
        );
    }
}
