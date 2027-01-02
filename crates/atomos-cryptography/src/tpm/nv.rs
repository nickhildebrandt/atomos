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

use atomos_tss2::{Auth, Capability, Context, Entity, Hierarchy, Object, SessionKind, response};

use super::context::{kept, salted};
use super::policy::{attempted, parameters_bound, walked};
use super::{Error, Step, Tpm, refused, refused_in_policy};
use crate::tpm_policy::nv::{NvIndex, owners};

/// `TPM_CAP_TPM_PROPERTIES`.
const PROPERTIES: u32 = 0x0000_0006;
/// `TPM_PT_PERMANENT`, the first property of `TPM_PT_VAR`.
const PERMANENT: u32 = 0x0000_0200;
/// `TPM_PT_STARTUP_CLEAR`, the property after the permanent one.
const STARTUP_CLEAR: u32 = 0x0000_0201;
/// `TPM_PT_NV_WRITE_RECOVERY`.
const WRITE_RECOVERY: u32 = 0x0000_0123;
/// `TPM_PT_LOCKOUT_COUNTER`, `TPM_PT_VAR`'s fifteenth.
const LOCKOUT_COUNTER: u32 = 0x0000_020e;
/// `TPM_PT_MAX_AUTH_FAIL`, the property after the lockout counter.
const MAX_AUTH_FAIL: u32 = 0x0000_020f;
/// `TPM_PT_LOCKOUT_INTERVAL`, the property after the most failures.
const LOCKOUT_INTERVAL: u32 = 0x0000_0210;

/// Who authorises a write of an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvWriter<'a> {
    /// The index's own authorization value, which atomos's are defined
    /// with empty (`TPMA_NV_AUTHWRITE`).
    Own,
    /// A policy session walked through these steps (`TPMA_NV_POLICYWRITE`).
    /// Where they bind the command's parameters ([`Step::CpHash`]), the
    /// data crosses unencrypted, and a [`NvData::Secret`] is refused.
    Policy(&'a [Step]),
}

/// What an NV write carries, as its caller types it: whether it may cross
/// the bus between the processor and the TPM in the clear.
///
/// A session walked through a policy that binds the command's parameters
/// ([`Step::CpHash`]) sends them unencrypted, as the TPM takes the `cpHash`
/// over them as they cross (TPM 2.0 Part 1, §18.7 and §21). So a secret is
/// refused under such a policy before anything is asked of the TPM
/// ([`Error::Unfit`]), never sent in the clear: it is written by the
/// index's own authorization value, or, where an approval must name it, an
/// object is sealed to it first and the object's public result written
/// under the approval. What the TPM answers stays encrypted either way.
#[derive(Clone, Copy)]
pub enum NvData<'a> {
    /// No secret: what an approval names, anyone may read and the seal's
    /// policies hold -- a policy's digest, an epoch, a count.
    Open(&'a [u8]),
    /// A secret: it crosses encrypted, or not at all.
    Secret(&'a [u8]),
}

impl std::fmt::Debug for NvData<'_> {
    /// An open write's bytes; a secret's length alone.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(bytes) => formatter.debug_tuple("Open").field(bytes).finish(),
            Self::Secret(bytes) => write!(formatter, "Secret({} bytes)", bytes.len()),
        }
    }
}

/// `data`'s bytes, where `writer` sends them as their kind allows: a
/// secret under a policy that binds the command's parameters, which would
/// cross in the clear, refused.
fn sendable<'a>(data: NvData<'a>, writer: &NvWriter<'_>) -> Result<&'a [u8], Error> {
    match (data, writer) {
        (NvData::Secret(_), NvWriter::Policy(steps)) if parameters_bound(steps) => {
            Err(Error::Unfit(
                "a secret written under a policy that binds the command's parameters, which \
                 would cross to the TPM in the clear"
                    .to_owned(),
            ))
        }
        (NvData::Open(bytes) | NvData::Secret(bytes), _) => Ok(bytes),
    }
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
        found_at(&self.context, index.handle())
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
        found_at(&self.context, handle)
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
    /// [`Error::Refused`] where the TPM refused, among it an index already
    /// there (`TPM_RC_NV_DEFINED`) and an owner's authorization not `owner`
    /// (`TPM_RC_BAD_AUTH`); [`Error::Busy`] where it could not for now.
    pub fn nv_define(&mut self, parent: u32, index: NvIndex, policy: &[u8]) -> Result<(), Error> {
        let public = index.public(policy, false).marshalled();
        let context = &self.context;
        let parent = kept(context, parent)?;
        let session = salted(context, &parent, SessionKind::Hmac)?;
        owned(
            "TPM2_NV_DefineSpace",
            context.nv_define_space(
                Entity::Hierarchy(Hierarchy::Owner),
                &[Auth::Session(&session)],
                &[],
                &public,
            ),
        )
        .map(drop)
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
        let context = &self.context;
        let parent = kept(context, parent)?;
        let index = nv_named(context, index.handle(), name)?;
        let session = salted(context, &parent, SessionKind::Hmac)?;
        esys(
            "TPM2_NV_UndefineSpace",
            context.nv_undefine_space(
                Entity::Hierarchy(Hierarchy::Owner),
                index,
                &[Auth::Session(&session)],
            ),
        )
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
        nv_act(
            &self.context,
            parent,
            index.handle(),
            name,
            SessionKind::Hmac,
            read_count,
        )
    }

    /// `data` written at the start of atomos's index `index`, named `name`,
    /// authorised as `writer` says, in a session salted by `parent`: a
    /// secret encrypted as it crosses, or refused where it would not be
    /// ([`NvData`]). A PCR measured while a policy session is open fails
    /// it, and a new session is started and walked through the policy
    /// again, as [`Self::sign`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::PolicyRefused`] where a policy does not hold;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of the
    /// sessions; [`Error::Unfit`] for more data than one write takes, or a
    /// secret under a policy that binds the command's parameters;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused.
    pub fn nv_write(
        &mut self,
        parent: u32,
        index: NvIndex,
        name: &[u8],
        data: NvData<'_>,
        writer: &NvWriter<'_>,
    ) -> Result<(), Error> {
        let data = sendable(data, writer)?;
        if data.len() > MOST_WRITTEN {
            return Err(Error::Unfit(format!(
                "{} bytes are more than an NV write takes",
                data.len()
            )));
        }
        let context = &self.context;
        attempted(&mut (), |()| {
            nv_act(
                context,
                parent,
                index.handle(),
                name,
                session_of(writer),
                |context, index, session| {
                    if let NvWriter::Policy(steps) = writer {
                        walked(context, session, steps)?;
                    }
                    let written = context.nv_write(
                        Entity::Object(index),
                        index,
                        &[Auth::Session(session)],
                        data,
                        0,
                    );
                    answered_as(writer, "TPM2_NV_Write", written)
                },
            )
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
        self.nv_increment_by(parent, index, name, &NvWriter::Own)
    }

    /// atomos's counter `index`, named `name`, counted once, authorised as
    /// `writer` says, in a session salted by `parent`: the gate of Setup's
    /// first writes, which its policy alone counts
    /// (`crate::tpm_policy::root`). A PCR measured while a policy session
    /// is open fails it, and a new session is started and walked through
    /// the policy again, as [`Self::nv_write`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::PolicyRefused`] where a policy does not hold;
    /// [`Error::PcrsChanged`] where a PCR was measured during each of the
    /// sessions; [`Error::Unfit`] for a step the TPM takes in no form -- a
    /// reference longer than a digest, a `PolicyOR` of fewer than two or
    /// more than eight branches; [`Error::Refused`] or [`Error::Busy`]
    /// where the TPM refused.
    pub fn nv_increment_by(
        &mut self,
        parent: u32,
        index: NvIndex,
        name: &[u8],
        writer: &NvWriter<'_>,
    ) -> Result<(), Error> {
        let context = &self.context;
        attempted(&mut (), |()| {
            nv_act(
                context,
                parent,
                index.handle(),
                name,
                session_of(writer),
                |context, index, session| {
                    if let NvWriter::Policy(steps) = writer {
                        walked(context, session, steps)?;
                    }
                    let counted = context.nv_increment(
                        Entity::Object(index),
                        index,
                        &[Auth::Session(session)],
                    );
                    answered_as(writer, "TPM2_NV_Increment", counted)
                },
            )
        })
    }

    /// What atomos's index `index`, named `name`, holds -- its
    /// [`NvIndex::size`] bytes from the start -- read by its own
    /// authorization value in a session salted by `parent`: the seal's root
    /// and state as `crate::tpm_policy::root::Held::read` reads them, the
    /// signer epoch's count.
    ///
    /// # Errors
    ///
    /// [`Error::Empty`] where the TPM holds no index there;
    /// [`Error::Renamed`] where the one there is named otherwise;
    /// [`Error::Refused`] or [`Error::Busy`] where the TPM refused, among it
    /// an index never written (`TPM_RC_NV_UNINITIALIZED`).
    pub fn nv_read(&mut self, parent: u32, index: NvIndex, name: &[u8]) -> Result<Vec<u8>, Error> {
        let size = index.size();
        nv_act(
            &self.context,
            parent,
            index.handle(),
            name,
            SessionKind::Hmac,
            |context, index, session| {
                esys(
                    "TPM2_NV_Read",
                    context.nv_read(
                        Entity::Object(index),
                        index,
                        &[Auth::Session(session)],
                        size,
                        0,
                    ),
                )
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
        nv_act(
            &self.context,
            parent,
            index.handle(),
            name,
            SessionKind::Hmac,
            |context, index, session| {
                loop {
                    let count = read_count(context, index, session)?;
                    if count >= target {
                        return Ok(count);
                    }
                    esys(
                        "TPM2_NV_Increment",
                        context.nv_increment(
                            Entity::Object(index),
                            index,
                            &[Auth::Session(session)],
                        ),
                    )?;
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
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context
                .get_capability(&[], PROPERTIES, WRITE_RECOVERY, 1),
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
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context.get_capability(&[], PROPERTIES, PERMANENT, 1),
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
        let (answered, _) = esys(
            "TPM2_GetCapability",
            self.context
                .get_capability(&[], PROPERTIES, PERMANENT, LOCKOUT_RANGE),
        )?;
        lockout(&answered).ok_or(Error::Unmarshalled(
            "the TPM's dictionary-attack properties",
        ))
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
        if authorization.len() > 64 {
            return Err(Error::Unfit(format!(
                "an authorization value of {} bytes, more than a TPM takes",
                authorization.len()
            )));
        }
        esys(
            "Esys_TR_SetAuth",
            self.context
                .tr_set_auth(Entity::Hierarchy(Hierarchy::Owner), authorization),
        )
    }
}

/// The most bytes one `TPM2_NV_Write` takes: `MAX_NV_BUFFER_SIZE` of
/// tpm2-tss's `TPM2B_MAX_NV_BUFFER`.
const MOST_WRITTEN: usize = 2048;

/// `act` on the index at `handle`, held to `name`, in a session of `kind`
/// salted by `parent`: the session flushed and the index's handle closed
/// after, whatever `act` did.
fn nv_act<T>(
    context: &Context,
    parent: u32,
    handle: u32,
    name: &[u8],
    kind: SessionKind,
    act: impl FnOnce(&Context, &Object<'_>, &Object<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let parent = kept(context, parent)?;
    let index = nv_named(context, handle, name)?;
    let session = salted(context, &parent, kind)?;
    act(context, &index, &session)
}

/// The session a write by `writer` is authorised in: an HMAC session for
/// the index's own authorization value, a policy session for its policy.
fn session_of(writer: &NvWriter<'_>) -> SessionKind {
    match writer {
        NvWriter::Own => SessionKind::Hmac,
        NvWriter::Policy(_) => SessionKind::Policy,
    }
}

/// What the TPM answered `command`, a write authorised by `writer`: under
/// a policy, a refusal says whether the policy held ([`refused_in_policy`]);
/// a busy TPM, or a write by the index's own value, as any command's.
fn answered_as(
    writer: &NvWriter<'_>,
    command: &'static str,
    answered: Result<(), atomos_tss2::Error>,
) -> Result<(), Error> {
    match (writer, answered) {
        (NvWriter::Policy(_), Err(why)) if !busy(&why) => Err(refused_in_policy(command, &why)),
        (_, answered) => esys(command, answered),
    }
}

/// The count `index` holds, read by its own authorization value in
/// `session`: its [`COUNT_SIZE`] bytes, the most significant first.
fn read_count(context: &Context, index: &Object<'_>, session: &Object<'_>) -> Result<u64, Error> {
    let read = context.nv_read(
        Entity::Object(index),
        index,
        &[Auth::Session(session)],
        COUNT_SIZE,
        0,
    );
    count_of(&esys("TPM2_NV_Read", read)?)
}

/// The stack's handle of the NV index at `handle`, its Name `name`.
pub(super) fn nv_named<'c>(
    context: &'c Context,
    handle: u32,
    name: &[u8],
) -> Result<Object<'c>, Error> {
    let index = nv_handle(context, handle)?.ok_or(Error::Empty(handle))?;
    let found = esys("Esys_TR_GetName", context.tr_get_name(&index))?;
    if found == name {
        Ok(index)
    } else {
        Err(Error::Renamed {
            handle,
            found,
            expected: name.to_vec(),
        })
    }
}

/// What the TPM holds at the NV index `handle`: its public area and Name;
/// none where it holds no index there.
fn found_at(context: &Context, handle: u32) -> Result<Option<NvFound>, Error> {
    let Some(index) = nv_handle(context, handle)? else {
        return Ok(None);
    };
    let (public, name) = esys("TPM2_NV_ReadPublic", context.nv_read_public(&index))?;
    Ok(Some(NvFound { public, name }))
}

/// The stack's handle of the NV index at `handle`, its public area read
/// of the TPM; none where the TPM holds none there.
fn nv_handle(context: &Context, handle: u32) -> Result<Option<Object<'_>>, Error> {
    if !(0x0100_0000..=0x01ff_ffff).contains(&handle) {
        return Err(Error::Unfit(format!(
            "{handle:#010x} is no NV index's handle (0x01000000 to 0x01ffffff)"
        )));
    }
    match context.tr_from_tpm_public(handle) {
        Err(why) if why.response() == Some(response::HANDLE) => Ok(None),
        found => esys("TPM2_NV_ReadPublic", found).map(Some),
    }
}

/// [`esys`] for a command authorised by the owner hierarchy: where the TPM
/// answers that the authorization is not the hierarchy's
/// (`TPM_RC_BAD_AUTH`), the refusal says whose it is -- the owner's, which
/// another system set where atomos holds none (decision 0078, the research's
/// row "Owner authorization set and forgotten") -- beside the TPM's words.
fn owned<T>(call: &'static str, answer: Result<T, atomos_tss2::Error>) -> Result<T, Error> {
    match answer {
        Err(error) if error.response() == Some(response::BAD_AUTH) => Err(Error::Refused {
            command: call,
            answer: format!(
                "{}: the owner hierarchy's authorization is not the one given -- another system \
                 set one",
                atomos_error::said(&error)
            ),
        }),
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
fn write_recovery(answered: &Capability) -> Option<std::time::Duration> {
    property(answered, WRITE_RECOVERY)
        .map(|millis| std::time::Duration::from_millis(u64::from(millis)))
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
const LOCKOUT_RANGE: u32 = LOCKOUT_INTERVAL - PERMANENT + 1;

/// `TPMA_PERMANENT`'s `ownerAuthSet` (TPM 2.0 Part 2, §8.6).
const OWNER_AUTH_SET: u32 = 1;

/// `TPMA_PERMANENT`'s `lockoutAuthSet` (TPM 2.0 Part 2, §8.6).
const LOCKOUT_AUTH_SET: u32 = 1 << 2;

/// `TPMA_STARTUP_CLEAR`'s `orderly` (TPM 2.0 Part 2, §8.7).
const ORDERLY: u32 = 1 << 31;

/// The [`Lockout`] in what `TPM2_GetCapability` answered when the TPM's
/// properties were asked from `TPM_PT_PERMANENT` on: none where the
/// answer lacks one of the five.
fn lockout(answered: &Capability) -> Option<Lockout> {
    Some(Lockout {
        counter: property(answered, LOCKOUT_COUNTER)?,
        max_tries: property(answered, MAX_AUTH_FAIL)?,
        interval: std::time::Duration::from_secs(u64::from(property(answered, LOCKOUT_INTERVAL)?)),
        authorization_set: lockout_set(answered)?,
        orderly: orderly(answered)?,
    })
}

/// Whether `TPMA_PERMANENT`, in what `TPM2_GetCapability` answered when
/// the TPM's properties were asked from `TPM_PT_PERMANENT` on, has
/// `ownerAuthSet`, its bit 0: none answered is none set.
fn owner_set(answered: &Capability) -> bool {
    property(answered, PERMANENT).is_some_and(|permanent| permanent & OWNER_AUTH_SET != 0)
}

/// Whether `TPMA_PERMANENT`, in what `TPM2_GetCapability` answered, has
/// `lockoutAuthSet`, its bit 2: none where it answered no `TPMA_PERMANENT`.
fn lockout_set(answered: &Capability) -> Option<bool> {
    property(answered, PERMANENT).map(|permanent| permanent & LOCKOUT_AUTH_SET != 0)
}

/// Whether `TPMA_STARTUP_CLEAR`, in what `TPM2_GetCapability` answered,
/// has `orderly`, its bit 31: none where it answered no
/// `TPMA_STARTUP_CLEAR`.
fn orderly(answered: &Capability) -> Option<bool> {
    property(answered, STARTUP_CLEAR).map(|startup| startup & ORDERLY != 0)
}

/// The value of `tag` among the TPM's properties `answered` holds.
pub(super) fn property(answered: &Capability, tag: u32) -> Option<u32> {
    match answered {
        Capability::Properties(properties) => properties
            .iter()
            .find(|(property, _)| *property == tag)
            .map(|&(_, value)| value),
        Capability::Commands(_) | Capability::Other(_) => None,
    }
}

/// The answer of the TPM stack's call `call` -- by its name in TPM 2.0
/// Part 3 for a command sent, in the TCG ESAPI for one the stack answers
/// itself -- as this module's: where the TPM answers that it cannot do it
/// for now ([`busy`]), [`Error::Busy`]; any other failure [`refused`] --
/// a write under a policy's [`refused_in_policy`]. Every call of the
/// module to the stack goes through it, so that one arm says every
/// refusal, proven by each refusal its oracles ask of a TPM.
pub(super) fn esys<T>(
    call: &'static str,
    answer: Result<T, atomos_tss2::Error>,
) -> Result<T, Error> {
    answer.map_err(|error| {
        if busy(&error) {
            Error::Busy {
                command: call,
                answer: atomos_error::said(&error),
            }
        } else {
            refused(call, &error)
        }
    })
}

/// Whether `error` is the TPM's answer that it cannot do the command for
/// now and may later (TPM 2.0 Part 2, `TPM_RC`'s warnings): it limits its
/// rate of NV writes, its NV memory is not available, it tests itself, it
/// asks to be asked again, or it yielded.
fn busy(error: &atomos_tss2::Error) -> bool {
    matches!(
        error.response(),
        Some(
            response::NV_RATE
                | response::RETRY
                | response::NV_UNAVAILABLE
                | response::TESTING
                | response::YIELDED
        )
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_tss2::Capability;

    use super::{
        LOCKOUT_COUNTER, LOCKOUT_INTERVAL, Lockout, MAX_AUTH_FAIL, NvData, NvWriter, PERMANENT,
        STARTUP_CLEAR, WRITE_RECOVERY, count_of, lockout, owner_set, sendable, write_recovery,
    };
    use crate::tpm::{Error, Step};

    /// `TPM_PT_AUDIT_COUNTER_0`, a property after the write recovery.
    const AUDIT_COUNTER_0: u32 = 0x0000_0213;
    /// `TPM_PT_HR_NV_INDEX`, the property after the startup's attributes.
    const HR_NV_INDEX: u32 = 0x0000_0202;
    /// `TPM_PT_LOADED_CURVES`, the property before the lockout counter.
    const LOADED_CURVES: u32 = 0x0000_020d;

    /// The TPM's properties as `TPM2_GetCapability` answers them: `listed`,
    /// each property with its value, in the order given.
    fn properties(listed: &[(u32, u32)]) -> Capability {
        Capability::Properties(listed.to_vec())
    }

    /// Verifies: REQ-TPM-23. Technique: partition. Oracle: specification
    /// (TPM 2.0 Part 2, §6.13, `TPM_PT_NV_WRITE_RECOVERY`: milliseconds;
    /// `TPM2_GetCapability` answers the properties from the one asked on,
    /// and none it does not have).
    #[test]
    fn the_time_a_tpm_names_before_another_nv_write_is_its_milliseconds_or_none() {
        assert_eq!(
            write_recovery(&properties(&[(WRITE_RECOVERY, 25), (AUDIT_COUNTER_0, 7)]))
                .map(|named| named.as_millis()),
            Some(25)
        );
        assert_eq!(
            write_recovery(&properties(&[(WRITE_RECOVERY, 0)])),
            Some(Duration::ZERO)
        );
        // Answered from a later property on: the TPM names none.
        assert_eq!(write_recovery(&properties(&[(AUDIT_COUNTER_0, 25)])), None);
        assert_eq!(write_recovery(&properties(&[])), None);
        assert_eq!(write_recovery(&Capability::Commands(Vec::new())), None);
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
                owner_set(&properties(&[(PERMANENT, value)])),
                set,
                "{value:#b}"
            );
        }
        assert!(!owner_set(&properties(&[(STARTUP_CLEAR, 1)])));
        assert!(!owner_set(&Capability::Other(1)));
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
    fn variable(permanent: u32, startup: u32) -> Capability {
        properties(&[
            (PERMANENT, permanent),
            (STARTUP_CLEAR, startup),
            (HR_NV_INDEX, 2),
            (LOADED_CURVES, 3),
            (LOCKOUT_COUNTER, 3),
            (MAX_AUTH_FAIL, 32),
            (LOCKOUT_INTERVAL, 900),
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
            (PERMANENT, 0),
            (STARTUP_CLEAR, 0),
            (LOCKOUT_COUNTER, 3),
            (MAX_AUTH_FAIL, 32),
            (LOCKOUT_INTERVAL, 900),
        ];
        for missing in 0..figures.len() {
            let mut short = figures.to_vec();
            short.remove(missing);
            assert_eq!(lockout(&properties(&short)), None, "{missing}");
        }
        assert_eq!(lockout(&Capability::Other(1)), None);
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

    /// Verifies: REQ-TPM-38. Technique: decision-table. Oracle:
    /// specification (TPM 2.0 Part 1, §18.7 and §21: the `cpHash` is taken
    /// over the parameters as the command carries them, so a session bound
    /// to one sends them unencrypted).
    ///
    /// Each kind of data by each writer: sent, but a secret under a policy
    /// that binds the command's parameters, refused before the TPM is
    /// asked. A secret's bytes are said by their length alone.
    #[test]
    fn a_secret_is_refused_exactly_where_its_write_would_cross_in_the_clear() {
        let bound = [Step::CommandCode(0x137), Step::CpHash([7; 32])];
        let unbound = [Step::CommandCode(0x137), Step::Pcrs(vec![7])];
        let (open, secret) = (NvData::Open(b"epoch"), NvData::Secret(b"key!"));
        for writer in [
            NvWriter::Own,
            NvWriter::Policy(&unbound),
            NvWriter::Policy(&bound),
        ] {
            assert_eq!(sendable(open, &writer).ok(), Some(&b"epoch"[..]));
            let sent = sendable(secret, &writer);
            if writer == NvWriter::Policy(&bound) {
                assert!(
                    matches!(&sent, Err(Error::Unfit(said)) if said.contains("in the clear")),
                    "{sent:?}"
                );
            } else {
                assert_eq!(sent.ok(), Some(&b"key!"[..]));
            }
        }
        assert_eq!(format!("{secret:?}"), "Secret(4 bytes)");
        assert_eq!(format!("{open:?}"), format!("Open({:?})", b"epoch"));
    }
}
