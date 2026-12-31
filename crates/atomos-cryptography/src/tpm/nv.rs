// SPDX-License-Identifier: Apache-2.0

//! NV indices: one's public area and Name read, one defined under the
//! owner hierarchy, taken away, read, written and counted -- each act on an
//! index the caller names by its Name as well as its handle.
//!
//! **The Name is the index.** Every act but the definition is handed the
//! Name the caller holds the index to: the index is read (`TPM2_NV_ReadPublic`,
//! the stack working its Name out of the public area the TPM answers) and
//! refused before anything is asked of it where its Name is another
//! ([`Error::Renamed`]). The act then runs in a session salted by the
//! storage parent and bound to it, whose HMAC covers the Names of the
//! handles the command names (TPM 2.0 Part 1, §19.6): an index taken away
//! and defined anew of other attributes or another policy between the read
//! and the act has another Name, which the TPM refuses the command for
//! (`TPM_RC_AUTH_FAIL`). So an index another program defined at the handle
//! is never read, written, counted or taken away as the caller's.

use tss_esapi::constants::SessionType;
use tss_esapi::handles::{NvIndexHandle, NvIndexTpmHandle, ObjectHandle, TpmHandle};
use tss_esapi::interface_types::resource_handles::{NvAuth, Provision};
use tss_esapi::interface_types::session_handles::AuthSession;
use tss_esapi::structures::{Auth, CapabilityData, MaxNvBuffer, NvPublic};
use tss_esapi::tss2_esys::TPM2_ALG_ID;

use super::{Error, Step, Tpm, refused, refused_in_policy};
use crate::tpm_policy::nv::{NvIndex, owners};

/// Who authorises a write of an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvWriter<'a> {
    /// The index's own authorization value, which atomos's are defined
    /// with empty (`TPMA_NV_AUTHWRITE`).
    Own,
    /// A policy session walked through these steps (`TPMA_NV_POLICYWRITE`).
    Policy(&'a [Step]),
}

/// An index's public area as the TPM answers it, and its Name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvFound {
    /// `TPMS_NV_PUBLIC` as TPM 2.0 marshals it (Part 2, §13.5).
    pub public: Vec<u8>,
    /// Its Name: the name algorithm's identifier, then the digest of the
    /// public area.
    pub name: Vec<u8>,
}

impl NvFound {
    /// The size of the index's data area, as the public area judged says
    /// it: the one answer the index is read by, never asked again.
    pub(super) fn data_size(&self) -> Result<usize, Error> {
        unmarshalled(&self.public).map(|public| public.data_size())
    }
}

impl Tpm {
    /// What the TPM holds at atomos's NV index `index`: its public area and
    /// Name; none where it holds no index there.
    ///
    /// atomos's indices are named by their [`NvIndex`] alone, never by a
    /// bare handle, so that no call reaches another index than the one the
    /// caller means (coretech-r81 K-3):
    ///
    /// ```no_run
    /// use atomos_cryptography::tpm::{Device, Tpm};
    /// use atomos_cryptography::tpm_policy::nv::NvIndex;
    ///
    /// # fn main() -> Result<(), atomos_cryptography::tpm::Error> {
    /// let mut tpm = Tpm::open(Device::Kernel)?;
    /// let index = NvIndex::Minimum;
    /// let name = index.name(&[], false);
    /// tpm.nv_found(index)?;
    /// tpm.nv_define(0x8100_0001, index, &[])?;
    /// tpm.nv_increment(0x8100_0001, index, &name)?;
    /// tpm.nv_undefine(0x8100_0001, index, &name)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// # fn bare(tpm: &mut atomos_cryptography::tpm::Tpm) {
    /// // A bare handle, the minimum's: refused by the compiler.
    /// let _ = tpm.nv_found(0x01A7_0001);
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn nv_found(&mut self, index: NvIndex) -> Result<Option<NvFound>, Error> {
        self.found_at(index.handle())
    }

    /// What the TPM holds at the NV index `handle` that is none of
    /// atomos's -- one its maker defined, the endorsement key's
    /// certificate among them (TCG EK Credential Profile) --: its public
    /// area and Name; none where it holds no index there. A handle of the
    /// owner's range, where atomos's own indices stand, is refused: those
    /// are named by their [`NvIndex`] alone ([`Self::nv_found`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a handle outside the NV indices' range or in
    /// the owner's; [`Error::Refused`] or [`Error::Busy`] where the TPM
    /// refused.
    pub fn nv_makers(&mut self, handle: u32) -> Result<Option<NvFound>, Error> {
        if owners(handle) {
            return Err(Error::Unfit(format!(
                "{handle:#010x} is in the owner's range of NV indices, where atomos names its \
                 own by their NvIndex alone"
            )));
        }
        self.found_at(handle)
    }

    /// What the TPM holds at the NV index `handle`: its public area and
    /// Name; none where it holds no index there.
    fn found_at(&mut self, handle: u32) -> Result<Option<NvFound>, Error> {
        let Some(mut object) = self.nv_handle(handle)? else {
            return Ok(None);
        };
        let read = esys(
            "TPM2_NV_ReadPublic",
            self.context.execute_without_session(|context| {
                context.nv_read_public(NvIndexHandle::from(object))
            }),
        );
        self.closed(&mut object);
        let (public, name) = read?;
        Ok(Some(NvFound {
            public: marshalled(&public)?,
            name: name.value().to_vec(),
        }))
    }

    /// atomos's index `index` defined, its public area built from the
    /// index's own attributes and size (`NvIndex::public`) with `policy` --
    /// the digest of its write policy, empty for one written by its own
    /// authorization value -- and an empty authorization value, under the
    /// owner hierarchy by the authorization the context was given
    /// ([`Tpm::owner`]), in a session salted by `parent`: the handle it
    /// defines cannot be another index's.
    ///
    /// ```compile_fail,E0308
    /// # fn bare(tpm: &mut atomos_cryptography::tpm::Tpm) {
    /// // A bare handle, the minimum's: refused by the compiler.
    /// let _ = tpm.nv_define(0x8100_0001, 0x01A7_0001, &[]);
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Unmarshalled`] for a public area the binding does not take;
    /// [`Error::Refused`] where the TPM refused, among it an index already
    /// there (`TPM_RC_NV_DEFINED`) and an owner's authorization not `owner`
    /// (`TPM_RC_BAD_AUTH`); [`Error::Busy`] where it could not for now.
    pub fn nv_define(&mut self, parent: u32, index: NvIndex, policy: &[u8]) -> Result<(), Error> {
        let public = unmarshalled(&index.public(policy, false).marshalled())?;
        let parent = self.kept(parent)?;
        let session = self.session(parent, SessionType::Hmac)?;
        let defined = owned(
            "TPM2_NV_DefineSpace",
            self.context.execute_with_session(Some(session), |context| {
                context.nv_define_space(Provision::Owner, None, public)
            }),
        );
        self.flushed(tss_esapi::handles::SessionHandle::from(session).into());
        let mut object = ObjectHandle::from(defined?);
        self.closed(&mut object);
        Ok(())
    }

    /// atomos's index `index`, named `name`, taken away under the owner
    /// hierarchy by the authorization the context was given
    /// ([`Tpm::owner`]), in a session salted by `parent`.
    ///
    /// ```compile_fail,E0308
    /// # fn bare(tpm: &mut atomos_cryptography::tpm::Tpm) {
    /// // A bare handle, the minimum's: refused by the compiler.
    /// let _ = tpm.nv_undefine(0x8100_0001, 0x01A7_0001, &[]);
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn nv_undefine(&mut self, parent: u32, index: NvIndex, name: &[u8]) -> Result<(), Error> {
        let parent = self.kept(parent)?;
        let object = self.nv_named(index.handle(), name)?;
        let session = self.session(parent, SessionType::Hmac);
        let undefined = session.and_then(|session| {
            let undefined = esys(
                "TPM2_NV_UndefineSpace",
                self.context.execute_with_session(Some(session), |context| {
                    context.nv_undefine_space(Provision::Owner, NvIndexHandle::from(object))
                }),
            );
            self.flushed(tss_esapi::handles::SessionHandle::from(session).into());
            undefined
        });
        if undefined.is_err() {
            let mut object = object;
            self.closed(&mut object);
        }
        undefined
    }

    /// The count atomos's index `index`, named `name`, holds -- its
    /// [`COUNT_SIZE`] bytes, the most significant first, as a counter holds
    /// its count (TPM 2.0 Part 2, `TPM_NT_COUNTER`) -- read by its own
    /// authorization value in a session salted by `parent`.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused, among it
    /// an index never written (`TPM_RC_NV_UNINITIALIZED`), and an answer of
    /// another size than eight bytes.
    pub fn nv_count(&mut self, parent: u32, index: NvIndex, name: &[u8]) -> Result<u64, Error> {
        self.nv_act(
            parent,
            index.handle(),
            name,
            SessionType::Hmac,
            |tpm, index, _| tpm.read_count(index),
        )
    }

    /// `data` written at the start of atomos's index `index`, named `name`,
    /// authorised as `writer` says, in a session salted by `parent`. A PCR
    /// measured while a policy session is open fails it, and a new session
    /// is started and walked through the policy again, as [`Self::sign`]
    /// does.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::PolicyRefused`] where a policy does not hold;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of the
    /// sessions; [`Error::Refused`] or [`Error::Busy`] where the TPM
    /// refused.
    pub fn nv_write(
        &mut self,
        parent: u32,
        index: NvIndex,
        name: &[u8],
        data: &[u8],
        writer: &NvWriter<'_>,
    ) -> Result<(), Error> {
        let data = MaxNvBuffer::try_from(data.to_vec()).map_err(|_| {
            Error::Unfit(format!(
                "{} bytes are more than an NV write takes",
                data.len()
            ))
        })?;
        let kind = match writer {
            NvWriter::Own => SessionType::Hmac,
            NvWriter::Policy(_) => SessionType::Policy,
        };
        super::policy::attempted(self, |tpm| {
            tpm.nv_act(parent, index.handle(), name, kind, |tpm, index, session| {
                if let NvWriter::Policy(steps) = writer {
                    tpm.walked(session, steps)?;
                }
                let written = tpm
                    .context
                    .nv_write(NvAuth::NvIndex(index), index, data.clone(), 0);
                match (writer, written) {
                    // Under a policy, a refusal says whether the policy held.
                    (NvWriter::Policy(_), Err(why)) if !busy(why) => {
                        Err(refused_in_policy("TPM2_NV_Write", why))
                    }
                    (_, written) => esys("TPM2_NV_Write", written),
                }
            })
        })
    }

    /// atomos's counter `index`, named `name`, counted once by its own
    /// authorization value in a session salted by `parent`.
    ///
    /// ```compile_fail,E0308
    /// # fn bare(tpm: &mut atomos_cryptography::tpm::Tpm) {
    /// // A bare handle, the minimum's: refused by the compiler.
    /// let _ = tpm.nv_increment(0x8100_0001, 0x01A7_0001, &[]);
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn nv_increment(&mut self, parent: u32, index: NvIndex, name: &[u8]) -> Result<(), Error> {
        self.nv_act(
            parent,
            index.handle(),
            name,
            SessionType::Hmac,
            |tpm, index, _| {
                let counted = tpm.context.nv_increment(NvAuth::NvIndex(index), index);
                esys("TPM2_NV_Increment", counted)
            },
        )
    }

    /// atomos's counter `index`, named `name` and written, counted up to
    /// `target` by its own authorization value in one session salted by
    /// `parent`: read, and while it holds less, counted once and read again
    /// -- what it holds at the end, `target` or more. Each count follows a
    /// read of the count before it, as a count of its own would, so nothing
    /// is counted past `target` by this act; one session and one look at
    /// the index for all of them, where a count of its own starts both
    /// anew: a TPM behind the kernel's resource manager answers each
    /// session's start and each command slowly (measured in
    /// `docs/measurements/0522-the-four-slow-tests-time-again.md`).
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused -- a
    /// count read of another size than a counter's eight bytes among it;
    /// the counts made before it stay made.
    pub fn nv_counted(
        &mut self,
        parent: u32,
        index: NvIndex,
        name: &[u8],
        target: u64,
    ) -> Result<u64, Error> {
        self.nv_act(
            parent,
            index.handle(),
            name,
            SessionType::Hmac,
            |tpm, index, _| {
                loop {
                    let count = tpm.read_count(index)?;
                    if count >= target {
                        return Ok(count);
                    }
                    let counted = tpm.context.nv_increment(NvAuth::NvIndex(index), index);
                    esys("TPM2_NV_Increment", counted)?;
                }
            },
        )
    }

    /// How long the TPM says it needs before it accepts another command that
    /// writes its NV memory, as it says it now (`TPM_PT_NV_WRITE_RECOVERY`,
    /// TPM 2.0 Part 2, §6.13: an approximation that may go up or down over
    /// time, so asked anew each time and never cached): the wait a TPM that
    /// limits its rate of NV writes (`TPM_RC_NV_RATE`) names. None where it
    /// names none.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn nv_write_recovery(&mut self) -> Result<Option<std::time::Duration>, Error> {
        use tss_esapi::constants::CapabilityType;
        let property = tss_esapi::constants::PropertyTag::WriteRecovery.into();
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context.execute_without_session(|context| {
                context.get_capability(CapabilityType::TpmProperties, property, 1)
            }),
        )?;
        Ok(write_recovery(&answered))
    }

    /// Whether an authorization was set for the TPM's owner hierarchy
    /// since it was last cleared (`TPMA_PERMANENT`'s `ownerAuthSet`, TPM 2.0
    /// Part 2, §8.6): what keeps every definition under it, and the making of
    /// a storage key, from whoever was not given it.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn owner_authorization_set(&mut self) -> Result<bool, Error> {
        use tss_esapi::constants::CapabilityType;
        let property = tss_esapi::constants::PropertyTag::Permanent.into();
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context.execute_without_session(|context| {
                context.get_capability(CapabilityType::TpmProperties, property, 1)
            }),
        )?;
        Ok(owner_set(&answered))
    }

    /// The TPM's dictionary-attack protection as it stands now
    /// ([`Lockout`]), read in one `TPM2_GetCapability` of its properties
    /// from `TPM_PT_PERMANENT` to `TPM_PT_LOCKOUT_INTERVAL`, one range of
    /// the variable properties (TPM 2.0 Part 2, §6.13): what a try at a
    /// password is weighed by before the TPM is asked with it.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused, and
    /// [`Error::Unmarshalled`] where it answered without the five.
    pub fn lockout(&mut self) -> Result<Lockout, Error> {
        use tss_esapi::constants::CapabilityType;
        let property = tss_esapi::constants::PropertyTag::Permanent.into();
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context.execute_without_session(|context| {
                context.get_capability(CapabilityType::TpmProperties, property, LOCKOUT_RANGE)
            }),
        )?;
        lockout(&answered).ok_or(Error::Unmarshalled(
            "the TPM's dictionary-attack properties",
        ))
    }

    /// `act` on the index at `handle`, held to `name`, in a session of
    /// `kind` salted by `parent` and set as the command's: the session
    /// flushed and the index's handle let go of after, whatever `act` did.
    fn nv_act<T>(
        &mut self,
        parent: u32,
        handle: u32,
        name: &[u8],
        kind: SessionType,
        act: impl FnOnce(&mut Self, NvIndexHandle, AuthSession) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let parent = self.kept(parent)?;
        let mut object = self.nv_named(handle, name)?;
        let acted = self.session(parent, kind).and_then(|session| {
            self.context.set_sessions((Some(session), None, None));
            let acted = act(self, NvIndexHandle::from(object), session);
            self.context.clear_sessions();
            self.flushed(tss_esapi::handles::SessionHandle::from(session).into());
            acted
        });
        self.closed(&mut object);
        acted
    }

    /// The count `index` holds, read in the session already set: its
    /// [`COUNT_SIZE`] bytes, the most significant first.
    fn read_count(&mut self, index: NvIndexHandle) -> Result<u64, Error> {
        let read = self
            .context
            .nv_read(NvAuth::NvIndex(index), index, COUNT_SIZE, 0);
        count_of(esys("TPM2_NV_Read", read)?.value())
    }

    /// The stack's handle of the NV index at `handle`, its Name `name`.
    pub(super) fn nv_named(&mut self, handle: u32, name: &[u8]) -> Result<ObjectHandle, Error> {
        let mut object = self.nv_handle(handle)?.ok_or(Error::Empty(handle))?;
        let found = esys("Esys_TR_GetName", self.context.tr_get_name(object));
        match found {
            Ok(found) if found.value() == name => Ok(object),
            other => {
                self.closed(&mut object);
                let found = other?;
                Err(Error::Renamed {
                    handle,
                    found: found.value().to_vec(),
                    expected: name.to_vec(),
                })
            }
        }
    }

    /// The stack's handle of the NV index at `handle`, its public area read
    /// of the TPM; none where the TPM holds none there.
    fn nv_handle(&mut self, handle: u32) -> Result<Option<ObjectHandle>, Error> {
        let index = NvIndexTpmHandle::new(handle).map_err(|_| {
            Error::Unfit(format!(
                "{handle:#010x} is no NV index's handle (0x01000000 to 0x01ffffff)"
            ))
        })?;
        match self.context.tr_from_tpm_public(TpmHandle::NvIndex(index)) {
            Err(tss_esapi::Error::Tss2Error(code))
                if code.kind()
                    == Some(tss_esapi::constants::response_code::Tss2ResponseCodeKind::Handle) =>
            {
                Ok(None)
            }
            found => esys("TPM2_NV_ReadPublic", found).map(Some),
        }
    }

    /// The owner hierarchy's authorization value, `authorization`, for the
    /// commands that follow: a definition or a taking away of an NV index,
    /// as atomos Setup will give it once it sets and escrows one (roadmap
    /// M4.64). Empty until given, as a TPM nobody took ownership of has it.
    ///
    /// # Errors
    ///
    /// [`Error::Unfit`] for a value longer than a digest, which no TPM
    /// takes.
    pub fn owner(&mut self, authorization: &[u8]) -> Result<(), Error> {
        let auth = Auth::try_from(authorization.to_vec()).map_err(|_| {
            Error::Unfit(format!(
                "an authorization value of {} bytes, more than a TPM takes",
                authorization.len()
            ))
        })?;
        esys(
            "Esys_TR_SetAuth",
            self.context.tr_set_auth(ObjectHandle::Owner, auth),
        )
    }

    /// `object`, a handle of the stack's own, let go of: whatever the stack
    /// answers, as nothing more can be done with it.
    pub(super) fn closed(&mut self, object: &mut ObjectHandle) {
        // A handle the stack no longer holds needs no closing; nothing to say.
        let _closed: Result<(), _> = self.context.tr_close(object);
    }
}

/// [`esys`] for a command authorised by the owner hierarchy: where the TPM
/// answers that the authorization is not the hierarchy's
/// (`TPM_RC_BAD_AUTH`), the refusal says whose it is -- the owner's, which
/// another system set where atomos holds none (decision 0078, the research's
/// row "Owner authorization set and forgotten") -- beside the TPM's words.
fn owned<T>(call: &'static str, answer: Result<T, tss_esapi::Error>) -> Result<T, Error> {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Answered;
    match answer {
        Err(error @ tss_esapi::Error::Tss2Error(code))
            if code.kind() == Some(Answered::BadAuth) =>
        {
            Err(Error::Refused {
                command: call,
                answer: format!(
                    "{}: the owner hierarchy's authorization is not the one given -- another \
                     system set one",
                    atomos_error::said(&error)
                ),
            })
        }
        answer => esys(call, answer),
    }
}

/// The size of a counter's count, in bytes (TPM 2.0 Part 2,
/// `TPM_NT_COUNTER`): what [`Tpm::nv_count`] and [`Tpm::nv_counted`] read.
pub const COUNT_SIZE: u16 = 8;

/// The count `bytes`, as `TPM2_NV_Read` answered them, say: their eight,
/// the most significant first (TPM 2.0 Part 2, `TPM_NT_COUNTER`).
///
/// # Errors
///
/// [`Error::Refused`] for an answer of another size, which no TPM gives.
fn count_of(bytes: &[u8]) -> Result<u64, Error> {
    let count: [u8; COUNT_SIZE as usize] = bytes.try_into().map_err(|_| Error::Refused {
        command: "TPM2_NV_Read",
        answer: format!("{} bytes of a count, which holds {COUNT_SIZE}", bytes.len()),
    })?;
    Ok(u64::from_be_bytes(count))
}

/// The time TPM 2.0 names `TPM_PT_NV_WRITE_RECOVERY`, in milliseconds, in
/// what `TPM2_GetCapability` answered when the TPM's properties were asked
/// from that one on: none where the answer holds no such property -- the
/// TPM has none to name, or answered of another capability.
fn write_recovery(answered: &CapabilityData) -> Option<std::time::Duration> {
    property(answered, tss_esapi::constants::PropertyTag::WriteRecovery)
        .map(|recovery| std::time::Duration::from_millis(u64::from(recovery)))
}

/// The TPM's dictionary-attack protection as it stands (TPM 2.0 Part 1,
/// §19.8.6; Part 2, §6.13, §8.6, §8.7): the failures it has counted, the
/// count it locks out at, the time it forgives one in, whether anybody but
/// the holder of an authorization can reset the count, and whether its
/// last start came after an orderly shutdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    /// `TPM_PT_LOCKOUT_COUNTER`: the failures it counts now.
    pub counter: u32,
    /// `TPM_PT_MAX_AUTH_FAIL`: the count at which it refuses every
    /// authorization under its protection.
    pub max_tries: u32,
    /// `TPM_PT_LOCKOUT_INTERVAL`: how long it runs without a failure before
    /// it forgives one -- that time started again at each failure and at
    /// its start, and the part of it that has run told to nobody.
    pub interval: std::time::Duration,
    /// `TPMA_PERMANENT`'s `lockoutAuthSet`: an authorization is set for the
    /// lockout hierarchy, which `TPM2_DictionaryAttackLockReset` and
    /// `TPM2_DictionaryAttackParameters` need. Clear, whoever starts
    /// another system on the machine resets the count to nought, or sets
    /// other figures.
    pub authorization_set: bool,
    /// `TPMA_STARTUP_CLEAR`'s `orderly`: the TPM's last start followed a
    /// `TPM2_Shutdown`. Clear, power was cut, or the machine reset, without
    /// one -- a start the TPM counts as one more failure where its recovery
    /// time is not nought (Part 1, §19.8.6).
    pub orderly: bool,
}

/// How many variable properties [`Tpm::lockout`] asks for: from
/// `TPM_PT_PERMANENT` to `TPM_PT_LOCKOUT_INTERVAL`, both included.
const LOCKOUT_RANGE: u32 = tss_esapi::constants::tss::TPM2_PT_LOCKOUT_INTERVAL
    - tss_esapi::constants::tss::TPM2_PT_PERMANENT
    + 1;

/// `TPMA_PERMANENT`'s `ownerAuthSet` (TPM 2.0 Part 2, §8.6).
const OWNER_AUTH_SET: u32 = 1;

/// `TPMA_PERMANENT`'s `lockoutAuthSet` (TPM 2.0 Part 2, §8.6).
const LOCKOUT_AUTH_SET: u32 = 1 << 2;

/// `TPMA_STARTUP_CLEAR`'s `orderly` (TPM 2.0 Part 2, §8.7).
const ORDERLY: u32 = 1 << 31;

/// The [`Lockout`] in what `TPM2_GetCapability` answered when the TPM's
/// properties were asked from `TPM_PT_PERMANENT` on: none where the
/// answer lacks one of the five.
fn lockout(answered: &CapabilityData) -> Option<Lockout> {
    use tss_esapi::constants::PropertyTag;
    let value = |tag| property(answered, tag);
    Some(Lockout {
        counter: value(PropertyTag::LockoutCounter)?,
        max_tries: value(PropertyTag::MaxAuthFail)?,
        interval: std::time::Duration::from_secs(u64::from(value(PropertyTag::LockoutInterval)?)),
        authorization_set: lockout_set(answered)?,
        orderly: orderly(answered)?,
    })
}

/// The value of the property `tag` in what `TPM2_GetCapability` answered:
/// none where it holds none, or answered of another capability.
fn property(answered: &CapabilityData, tag: tss_esapi::constants::PropertyTag) -> Option<u32> {
    match answered {
        CapabilityData::TpmProperties(properties) => properties
            .find(tag)
            .map(tss_esapi::structures::TaggedProperty::value),
        _ => None,
    }
}

/// Whether `TPMA_PERMANENT`, in what `TPM2_GetCapability` answered when
/// the TPM's properties were asked from `TPM_PT_PERMANENT` on, has
/// `ownerAuthSet`, its bit 0: none answered is none set.
fn owner_set(answered: &CapabilityData) -> bool {
    property(answered, tss_esapi::constants::PropertyTag::Permanent)
        .is_some_and(|permanent| permanent & OWNER_AUTH_SET != 0)
}

/// Whether `TPMA_PERMANENT`, in what `TPM2_GetCapability` answered, has
/// `lockoutAuthSet`, its bit 2: none where it answered no `TPMA_PERMANENT`.
fn lockout_set(answered: &CapabilityData) -> Option<bool> {
    property(answered, tss_esapi::constants::PropertyTag::Permanent)
        .map(|permanent| permanent & LOCKOUT_AUTH_SET != 0)
}

/// Whether `TPMA_STARTUP_CLEAR`, in what `TPM2_GetCapability` answered,
/// has `orderly`, its bit 31: none where it answered no
/// `TPMA_STARTUP_CLEAR`.
fn orderly(answered: &CapabilityData) -> Option<bool> {
    property(answered, tss_esapi::constants::PropertyTag::StartupClear)
        .map(|startup| startup & ORDERLY != 0)
}

/// `public` as TPM 2.0 marshals `TPMS_NV_PUBLIC`.
fn marshalled(public: &NvPublic) -> Result<Vec<u8>, Error> {
    let attributes: u32 = esys("TPM2_NV_ReadPublic", public.attributes().try_into())?;
    let policy = public.authorization_policy().value();
    let mut out = Vec::with_capacity(14 + policy.len());
    out.extend_from_slice(&u32::from(public.nv_index()).to_be_bytes());
    out.extend_from_slice(&TPM2_ALG_ID::from(public.name_algorithm()).to_be_bytes());
    out.extend_from_slice(&attributes.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(policy.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(policy);
    out.extend_from_slice(
        &u16::try_from(public.data_size())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    Ok(out)
}

/// `TPMS_NV_PUBLIC` from its bytes as TPM 2.0 marshals it, nothing after.
fn unmarshalled(bytes: &[u8]) -> Result<NvPublic, Error> {
    let unread = || Error::Unmarshalled("TPMS_NV_PUBLIC");
    let take = |at: usize, length: usize| bytes.get(at..at + length).ok_or_else(unread);
    let u16_at = |at: usize| take(at, 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    let u32_at = |at: usize| take(at, 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let handle = u32_at(0)?;
    let algorithm = u16_at(4)?;
    let attributes = u32_at(6)?;
    let policy_length = usize::from(u16_at(10)?);
    let policy = take(12, policy_length)?.to_vec();
    let size = u16_at(12 + policy_length)?;
    if bytes.len() != 14 + policy_length {
        return Err(unread());
    }
    let built = NvPublic::builder()
        .with_nv_index(NvIndexTpmHandle::new(handle).map_err(|_| unread())?)
        .with_index_name_algorithm(
            tss_esapi::interface_types::algorithm::HashingAlgorithm::try_from(algorithm)
                .map_err(|_| unread())?,
        )
        .with_index_attributes(
            tss_esapi::attributes::NvIndexAttributes::try_from(attributes).map_err(|_| unread())?,
        )
        .with_index_auth_policy(
            tss_esapi::structures::Digest::try_from(policy).map_err(|_| unread())?,
        )
        .with_data_area_size(usize::from(size))
        .build();
    built.map_err(|_| unread())
}

/// The answer of the TPM stack's call `call` -- by its name in TPM 2.0
/// Part 3 for a command sent, in the TCG ESAPI for one the stack answers
/// itself -- as this module's: where the TPM answers that it cannot do it
/// for now ([`busy`]), [`Error::Busy`]; any other failure [`refused`] --
/// a write under a policy's [`refused_in_policy`]. Every call of the
/// module to the stack goes through it, so that one arm says every
/// refusal, proven by each refusal its oracles ask of a TPM. Of them,
/// `Esys_TR_GetName` and `Esys_TR_SetAuth` are answered by the stack
/// alone and fail only on a handle it does not hold -- never on one it
/// has just made, or the owner's --, and the attributes of a public area
/// read are converted back only after the stack took them.
fn esys<T>(call: &'static str, answer: Result<T, tss_esapi::Error>) -> Result<T, Error> {
    answer.map_err(|error| {
        if busy(error) {
            Error::Busy {
                command: call,
                answer: atomos_error::said(&error),
            }
        } else {
            refused(call, error)
        }
    })
}

/// Whether `error` is the TPM's answer that it cannot do the command for
/// now and may later (TPM 2.0 Part 2, `TPM_RC`'s warnings): it limits its
/// rate of NV writes, its NV memory is not available, it tests itself, it
/// asks to be asked again, or it yielded.
fn busy(error: tss_esapi::Error) -> bool {
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind as Answered;
    matches!(
        error,
        tss_esapi::Error::Tss2Error(code) if matches!(
            code.kind(),
            Some(
                Answered::NvRate
                    | Answered::Retry
                    | Answered::NvUnavailable
                    | Answered::Testing
                    | Answered::Yielded
            )
        )
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tss_esapi::constants::PropertyTag;
    use tss_esapi::structures::{
        CapabilityData, HandleList, TaggedProperty, TaggedTpmPropertyList,
    };

    use super::{Lockout, count_of, lockout, marshalled, owner_set, unmarshalled, write_recovery};
    use crate::tpm::Error;
    use crate::tpm_policy::nv::NvIndex;

    /// Verifies: REQ-TPM-22. Technique: boundary -- a public area too
    /// short, a byte longer than it says, of a hash no TPM names, and the
    /// one an index of atomos's is defined with. Oracle: specification
    /// (TPM 2.0 Part 2, §13.6, `TPMS_NV_PUBLIC`).
    #[test]
    fn a_public_area_is_read_whole_as_tpm_2_0_lays_it_out_and_no_other() {
        let public = NvIndex::Minimum.public(&[], false).marshalled();
        let read = unmarshalled(&public).expect("read");
        assert_eq!(read.data_size(), 8);
        assert_eq!(marshalled(&read).expect("written"), public);
        let mut longer = public.clone();
        longer.push(0);
        let mut unnamed = public.clone();
        unnamed[4..6].copy_from_slice(&[0xff, 0xff]);
        for bytes in [&public[..5], &longer[..], &unnamed[..]] {
            assert!(
                matches!(
                    unmarshalled(bytes),
                    Err(Error::Unmarshalled("TPMS_NV_PUBLIC"))
                ),
                "{bytes:02x?}"
            );
        }
    }

    /// The TPM's properties as `TPM2_GetCapability` answers them: `listed`,
    /// each property with its value, in the order given.
    fn properties(listed: &[(PropertyTag, u32)]) -> CapabilityData {
        CapabilityData::TpmProperties(
            TaggedTpmPropertyList::try_from(
                listed
                    .iter()
                    .map(|&(property, value)| TaggedProperty::new(property, value))
                    .collect::<Vec<_>>(),
            )
            .expect("a list of properties"),
        )
    }

    /// Verifies: REQ-TPM-23. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §6.13, `TPM_PT_NV_WRITE_RECOVERY`: milliseconds;
    /// `TPM2_GetCapability` answers the properties from the one asked on,
    /// and none it does not have).
    #[test]
    fn the_time_a_tpm_names_before_another_nv_write_is_its_milliseconds_or_none() {
        assert_eq!(
            write_recovery(&properties(&[
                (PropertyTag::WriteRecovery, 25),
                (PropertyTag::AuditCounter0, 7),
            ]))
            .map(|named| named.as_millis()),
            Some(25)
        );
        assert_eq!(
            write_recovery(&properties(&[(PropertyTag::WriteRecovery, 0)])),
            Some(Duration::ZERO)
        );
        // Answered from a later property on: the TPM names none.
        assert_eq!(
            write_recovery(&properties(&[(PropertyTag::AuditCounter0, 25)])),
            None
        );
        assert_eq!(write_recovery(&properties(&[])), None);
        assert_eq!(
            write_recovery(&CapabilityData::Handles(HandleList::new())),
            None
        );
    }

    /// Verifies: REQ-TPM-23. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §8.6, `TPMA_PERMANENT`: `ownerAuthSet` is bit 0, and
    /// the other bits say other things).
    #[test]
    fn an_owner_s_authorization_is_set_exactly_where_bit_0_of_the_permanent_attributes_is() {
        // ownerAuthSet (bit 0) alone and beside lockoutAuthSet (bit 2); none,
        // and endorsementAuthSet (bit 1) with lockoutAuthSet without it.
        for (value, set) in [(1, true), (0b101, true), (0, false), (0b110, false)] {
            assert_eq!(
                owner_set(&properties(&[(PropertyTag::Permanent, value)])),
                set,
                "{value:#b}"
            );
        }
        assert!(!owner_set(&properties(&[(PropertyTag::StartupClear, 1)])));
        assert!(!owner_set(&CapabilityData::Handles(HandleList::new())));
    }

    /// Verifies: REQ-TPM-22. Technique: boundary -- a count of eight bytes,
    /// the least and the greatest; none, one byte short and one over. Oracle:
    /// specification (TPM 2.0 Part 2, `TPM_NT_COUNTER`: eight bytes, the
    /// most significant first).
    #[test]
    fn a_count_is_its_eight_bytes_most_significant_first_and_no_other_size() {
        assert_eq!(count_of(&[0, 0, 0, 0, 0, 0, 1, 0x6a]), Ok(362));
        assert_eq!(count_of(&[0; 8]), Ok(0));
        assert_eq!(count_of(&[0xff; 8]), Ok(u64::MAX));
        for size in [0, 7, 9] {
            match count_of(&vec![0; size]) {
                Err(super::Error::Refused { command, answer }) => {
                    assert_eq!(command, "TPM2_NV_Read");
                    assert_eq!(answer, format!("{size} bytes of a count, which holds 8"));
                }
                other => panic!("{size} bytes: {other:?}"),
            }
        }
    }

    /// The variable properties as a TPM answers them from `TPM_PT_PERMANENT`
    /// on, with `permanent` and `startup` as its `TPMA_PERMANENT` and
    /// `TPMA_STARTUP_CLEAR`, and every other property between them.
    fn variable(permanent: u32, startup: u32) -> CapabilityData {
        properties(&[
            (PropertyTag::Permanent, permanent),
            (PropertyTag::StartupClear, startup),
            (PropertyTag::HrNvIndex, 2),
            (PropertyTag::LoadedCurves, 3),
            (PropertyTag::LockoutCounter, 3),
            (PropertyTag::MaxAuthFail, 32),
            (PropertyTag::LockoutInterval, 900),
        ])
    }

    /// Verifies: REQ-VAULT-356. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §6.13: `TPM_PT_LOCKOUT_COUNTER`,
    /// `TPM_PT_MAX_AUTH_FAIL` and `TPM_PT_LOCKOUT_INTERVAL`, the last in
    /// seconds, and `TPM_PT_PERMANENT` and `TPM_PT_STARTUP_CLEAR` before
    /// them in the same range; `TPM2_GetCapability` answers the properties
    /// from the one asked on).
    ///
    /// The five read as the TPM gives them, and none where one is missing
    /// or the answer is of another capability.
    #[test]
    fn the_tpm_s_dictionary_attack_figures_are_read_whole_or_not_at_all() {
        assert_eq!(
            lockout(&variable(0b100, 1 << 31)),
            Some(Lockout {
                counter: 3,
                max_tries: 32,
                interval: Duration::from_mins(15),
                authorization_set: true,
                orderly: true,
            })
        );
        let figures = [
            (PropertyTag::Permanent, 0),
            (PropertyTag::StartupClear, 0),
            (PropertyTag::LockoutCounter, 3),
            (PropertyTag::MaxAuthFail, 32),
            (PropertyTag::LockoutInterval, 900),
        ];
        for missing in 0..figures.len() {
            let mut short = figures.to_vec();
            short.remove(missing);
            assert_eq!(lockout(&properties(&short)), None, "{missing}");
        }
        assert_eq!(lockout(&CapabilityData::Handles(HandleList::new())), None);
    }

    /// Verifies: REQ-VAULT-356. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §8.6, `TPMA_PERMANENT`: `lockoutAuthSet` is bit 2,
    /// `ownerAuthSet` bit 0 and `endorsementAuthSet` bit 1; §8.7,
    /// `TPMA_STARTUP_CLEAR`: `orderly` is bit 31, the hierarchies' enables
    /// bits 0 to 3).
    ///
    /// The lockout's authorization is set exactly where bit 2 is, whatever
    /// the other bits; the last start was orderly exactly where bit 31 is.
    #[test]
    fn a_lockout_authorization_and_an_orderly_start_are_their_own_bits() {
        for (permanent, set) in [(0b000, false), (0b100, true), (0b001, false), (0b101, true)] {
            let read = lockout(&variable(permanent, 0)).expect("read");
            assert_eq!(read.authorization_set, set, "{permanent:#b}");
            assert_eq!(owner_set(&variable(permanent, 0)), permanent & 1 == 1);
        }
        for (startup, orderly) in [
            (0, false),
            (1 << 31, true),
            (0b1111, false),
            (u32::MAX, true),
        ] {
            let read = lockout(&variable(0, startup)).expect("read");
            assert_eq!(read.orderly, orderly, "{startup:#b}");
        }
    }
}
