// SPDX-License-Identifier: Apache-2.0

//! The context: which TPM is asked, and the sessions its commands run in.

use atomos_tss2::{Context, Object, SessionKind, Transmission, session};

use super::{Error, refused, response};

/// Which TPM is asked. Never taken from the environment: a program says
/// which, and a machine's program says [`Device::Kernel`], the one a build
/// without the tests' feature `tpm-emulator` has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Device {
    /// The kernel's resource manager in front of the machine's TPM,
    /// `/dev/tpmrm0`: what every program of an image asks.
    Kernel,
    /// `swtpm` serving on the loopback address at `port`, its control
    /// channel at the next: what a test asks, a TPM of its own. Behind the
    /// feature `tpm-emulator`, which only the tests' dependencies turn on
    /// (C-CRYPTO-3's `testing-only`), so that no shipped program holds a
    /// way to a TPM on a network port.
    #[cfg(feature = "tpm-emulator")]
    Emulator {
        /// The port its commands are sent to.
        port: u16,
    },
}

impl Device {
    /// The path of the kernel's resource manager.
    pub const KERNEL: &'static str = "/dev/tpmrm0";

    /// Where the binding's transmission interface reaches it.
    fn transmission(self) -> Transmission {
        match self {
            Self::Kernel => Transmission::Device(Self::KERNEL.to_owned()),
            #[cfg(feature = "tpm-emulator")]
            Self::Emulator { port } => Transmission::Swtpm {
                host: "127.0.0.1".to_owned(),
                port,
            },
        }
    }
}

impl std::fmt::Display for Device {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Kernel => out.write_str(Self::KERNEL),
            #[cfg(feature = "tpm-emulator")]
            Self::Emulator { port } => write!(out, "the emulator on 127.0.0.1:{port}"),
        }
    }
}

/// A TPM, asked through one context. Commands are answered in the order
/// they are sent; a `Tpm` is one process's, never shared between threads.
pub struct Tpm {
    /// The binding's context.
    pub(super) context: Context,
    /// What the TPM's answers gave reason to warn of, not yet taken
    /// ([`Tpm::warnings`]).
    pub(super) warnings: Vec<String>,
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
        let context = Context::open(&device.transmission()).map_err(|why| Error::Unreached {
            device: device.to_string(),
            why: atomos_error::said(&why),
        })?;
        Ok(Self {
            context,
            warnings: Vec::new(),
        })
    }

    /// What the TPM's answers since the last call gave reason to warn of,
    /// each a line to say -- a capability it did not answer, and the
    /// least taken in its place --, taken from the context.
    pub fn warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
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
            slot(pcr)?;
            let value = self
                .context
                .pcr_read(crate::tpm_policy::SHA256, pcr)
                .map_err(|why| refused("TPM2_PCR_Read", &why))?
                .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
                .ok_or_else(|| Error::Refused {
                    command: "TPM2_PCR_Read",
                    answer: format!("no SHA-256 value for PCR {pcr}: is the bank active?"),
                })?;
            values.push(value);
        }
        Ok(values)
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
        let context = &self.context;
        let parent = kept(context, parent)?;
        let session = salted(context, &parent, SessionKind::Hmac)?;
        context
            .get_random(&[atomos_tss2::Auth::Session(&session)], ASKED)
            .map_err(|why| refused("TPM2_GetRandom", &why))
    }

    /// The TPM's clock (`TPM2_ReadClock`, TPM 2.0 Part 3, §29.1): the
    /// milliseconds it was powered since it was cleared, and whether it
    /// says the clock was saved since it was last reported -- so that it
    /// cannot have gone back across a shutdown it was not told of.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the TPM does not answer.
    pub fn clock(&mut self) -> Result<Clock, Error> {
        let time = self
            .context
            .read_clock()
            .map_err(|why| refused("TPM2_ReadClock", &why))?;
        Ok(Clock {
            clock: time.clock,
            safe: time.safe,
        })
    }
}

/// The TPM's clock, as `TPMS_CLOCK_INFO` says it (TPM 2.0 Part 2, §10.11.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clock {
    /// `clock`, in milliseconds; never set back while `safe` holds.
    pub clock: u64,
    /// `safe`: whether no clock greater than this one was ever reported.
    pub safe: bool,
}

/// The object kept at the persistent `handle`, as a handle of `context`'s,
/// closed when it is dropped.
pub(super) fn kept(context: &Context, handle: u32) -> Result<Object<'_>, Error> {
    if !(0x8100_0000..=0x81ff_ffff).contains(&handle) {
        return Err(Error::Unfit(format!(
            "{handle:#010x} is no persistent handle (0x81000000 to 0x81ffffff)"
        )));
    }
    context.tr_from_tpm_public(handle).map_err(|why| {
        if why.response() == Some(response::HANDLE) {
            Error::Empty(handle)
        } else {
            refused("TPM2_ReadPublic", &why)
        }
    })
}

/// A session of `kind` salted by `parent`'s public key and bound to it,
/// its parameters encrypted both ways by AES-128 in CFB mode, its digest
/// SHA-256; flushed when it is dropped.
pub(super) fn salted<'c>(
    context: &'c Context,
    parent: &Object<'_>,
    kind: SessionKind,
) -> Result<Object<'c>, Error> {
    let session = context
        .start_auth_session(
            Some(parent),
            Some(parent),
            kind,
            true,
            crate::tpm_policy::SHA256,
        )
        .map_err(|why| refused("TPM2_StartAuthSession", &why))?;
    let both = session::DECRYPT | session::ENCRYPT;
    context
        .trsess_set_attributes(&session, both, both)
        .map_err(|why| refused("TPM2_StartAuthSession", &why))?;
    Ok(session)
}

/// How many bytes [`Tpm::random`] asks for: a SHA-256 digest's length.
pub const RANDOM: usize = 32;

/// [`RANDOM`] as `TPM2_GetRandom` takes it.
const ASKED: u16 = 32;

/// PCR `pcr`, where a TPM has it: 0 to 23.
pub(super) fn slot(pcr: u8) -> Result<u8, Error> {
    if pcr < crate::tpm_policy::PCRS {
        Ok(pcr)
    } else {
        Err(Error::Unfit(format!(
            "PCR {pcr} is beyond the 24 a TPM has"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::{Device, Tpm, slot};

    /// Verifies: REQ-TPM-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_kernel_s_device_is_said_by_its_path() {
        assert_eq!(Device::Kernel.to_string(), "/dev/tpmrm0");
    }

    /// Verifies: REQ-TPM-6. Technique: partition -- a test's own TPM, said
    /// by the loopback address it is asked at. Oracle: specification.
    #[cfg(feature = "tpm-emulator")]
    #[test]
    fn the_emulator_is_said_by_its_loopback_address() {
        assert_eq!(
            Device::Emulator { port: 2321 }.to_string(),
            "the emulator on 127.0.0.1:2321"
        );
    }

    /// Verifies: REQ-TPM-6. Technique: partition -- a test's own TPM,
    /// `swtpm` on the loopback, reached through the binding at the port it
    /// serves on, and answering there. Oracle: specification -- PCR 16, the
    /// debug PCR of the TCG's PC Client Platform TPM Profile, holds zero
    /// after `TPM2_Startup(CLEAR)`, which the emulator is started with.
    #[cfg(feature = "tpm-emulator")]
    #[test]
    fn the_emulator_is_reached_at_the_port_it_serves_on() {
        let directory = atomos_testkit::shallow::directory("tpm-context").expect("a directory");
        let emulator = atomos_testkit::tpm::Emulator::started(directory.path());
        let mut tpm = Tpm::open(Device::Emulator {
            port: emulator.port(),
        })
        .expect("the emulator reached");
        assert_eq!(tpm.pcrs(&[16]).expect("PCR 16 read"), [[0; 32]]);
    }

    /// Verifies: REQ-TPM-6. Technique: boundary. Oracle: specification.
    #[test]
    fn a_pcr_is_one_of_the_24_a_tpm_has_and_none_beyond_23_is() {
        assert_eq!(slot(0), Ok(0));
        assert_eq!(slot(23), Ok(23));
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
