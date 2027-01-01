// SPDX-License-Identifier: Apache-2.0

//! atomos's NV indices in the TPM
//! ([`atomos_cryptography::tpm_policy::nv::NvIndex`], decision 0094's table
//! as one type), each held to its Name before anything is asked of it: the
//! handle, the attributes it is defined with and its write policy. What the
//! TPM holds at an index's handle is atomos's index only where its Name is
//! the one atomos defines; anything else there -- defined by another
//! program, of other attributes, under another policy -- is said for what
//! it is and never read, written, counted or taken away (decision 0094;
//! D-20261223-0423-2: detect and warn, never repair).
//!
//! **Defined once, at the first start of an installation** ([`define`],
//! [`first_start`]; decision 0094 as amended 2026-12-31): under the owner
//! hierarchy, by the authorization that start holds, where the
//! installation's mark is on the ESP -- and by `atomos test`'s stand-in for
//! atomos Setup through the same function. Nothing else at run time defines
//! an index: one that is missing is said ([`Held::Absent`]), and its reader
//! decides what that means.
//!
//! **Each act in a session whose HMAC binds the Name**
//! (`atomos_cryptography::tpm`): an index taken away and defined anew
//! between its reading and the act is refused by the TPM itself.

use std::collections::BTreeMap;

use atomos_cryptography::tpm::{self as binding, NvWriter, Step, Tpm};
use atomos_cryptography::tpm_policy::nv::attribute::WRITTEN;
use atomos_cryptography::tpm_policy::nv::{Counter, NvIndex, Record};
use atomos_cryptography::tpm_policy::{self, Pcr};

use crate::Error;
use crate::parent::StorageParent;

// Every index atomos defines is read as a count ([`held`], through
// `Tpm::nv_count`): the model's size is the binding's, or this does not
// build.
const _: () = assert!(atomos_cryptography::tpm_policy::nv::SIZE == binding::COUNT_SIZE);

/// What the TPM holds at an index of atomos's, held to its Name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// No index at its handle.
    Absent,
    /// The index, defined and never written: a counter never counted, a
    /// record never filled.
    Unwritten,
    /// The index, written: its eight bytes as a count, most significant
    /// first.
    Written(u64),
    /// An index of its attributes and size under another write policy:
    /// atomos's, defined under another Secure Boot state, or another's of
    /// its shape -- which nothing tells apart, and nothing written there is
    /// trusted. Only an index written under a policy is ever this.
    Unbound,
}

impl Held {
    /// The count, where the index is written; none otherwise.
    #[must_use]
    pub fn written(self) -> Option<u64> {
        match self {
            Self::Written(count) => Some(count),
            Self::Absent | Self::Unwritten | Self::Unbound => None,
        }
    }
}

/// What the TPM holds at `index`, defined with the write policy `policy`
/// -- empty for an index written by its own authorization value -- read in
/// sessions salted by `parent`.
///
/// # Errors
///
/// [`Error::Foreign`] where an index there is named otherwise and is not
/// of `index`'s shape under another policy ([`Held::Unbound`]) -- another
/// program's; [`Error::Tpm`] where the TPM refused, an answer of another
/// size than a count's eight bytes among it.
pub fn held(
    tpm: &mut Tpm,
    parent: &StorageParent,
    index: NvIndex,
    policy: &[u8],
) -> Result<Held, Error> {
    let Some(found) = tpm.nv_found(index)? else {
        return Ok(Held::Absent);
    };
    let written = index.name(policy, true);
    if found.name == written {
        let count = tpm.nv_count(parent.handle(), index, &written)?;
        return Ok(Held::Written(count));
    }
    if found.name == index.name(policy, false) {
        return Ok(Held::Unwritten);
    }
    if index.policed() && shaped(index, &found.public) {
        return Ok(Held::Unbound);
    }
    Err(Error::Foreign {
        index,
        found: found.name,
    })
}

/// Whether `public` -- `TPMS_NV_PUBLIC` as the TPM answered it -- is of
/// `index`'s handle, name algorithm, attributes and size, whatever its
/// policy and whether it was written.
fn shaped(index: NvIndex, public: &[u8]) -> bool {
    let unpoliced = index.public(&[], false).marshalled();
    let Some(policy) = public
        .get(10..12)
        .map(|length| usize::from(u16::from_be_bytes([length[0], length[1]])))
    else {
        return false;
    };
    let attributes = attributes(public).map(|attributes| attributes & !WRITTEN);
    public.len() == 14 + policy
        && public[..6] == unpoliced[..6]
        && attributes == Some(index.attributes())
        && public[12 + policy..] == unpoliced[12..]
}

/// The `TPMA_NV` of `public` -- `TPMS_NV_PUBLIC` as the TPM answered it
/// (TPM 2.0 Part 2, §13.6: after the handle and the name algorithm); none
/// where the bytes end before it.
pub(crate) fn attributes(public: &[u8]) -> Option<u32> {
    public
        .get(6..10)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The counter `counter` counted once, as [`held`] finds it: written, or
/// never counted -- the TPM then starts it above every count any counter of
/// it ever had.
///
/// # Errors
///
/// [`Error::Missing`] where the TPM holds none at its handle;
/// [`Error::Foreign`] where the index there is named otherwise;
/// [`Error::Tpm`] where the TPM refused.
pub fn increment(tpm: &mut Tpm, parent: &StorageParent, counter: Counter) -> Result<(), Error> {
    let index = counter.index();
    let name = present(tpm, index, &[])?;
    tpm.nv_increment(parent.handle(), index, &name)?;
    Ok(())
}

/// `count` written into the record `record`, defined with the write policy
/// `policy`, authorised as `writer` says.
///
/// # Errors
///
/// [`Error::Missing`], [`Error::Foreign`] and [`Error::Tpm`] as
/// [`increment`].
pub fn write(
    tpm: &mut Tpm,
    parent: &StorageParent,
    record: Record,
    policy: &[u8],
    writer: &NvWriter<'_>,
    count: u64,
) -> Result<(), Error> {
    let index = record.index();
    let name = present(tpm, index, policy)?;
    tpm.nv_write(parent.handle(), index, &name, &count.to_be_bytes(), writer)?;
    Ok(())
}

/// `index` defined, with the write policy `policy`, under the owner
/// hierarchy by the authorization `tpm` was given
/// (`atomos_cryptography::tpm::Tpm::owner`): the lay's act as the machine
/// is installed ([`provision`]), and nothing else's. An index of atomos's already there, of
/// this Name written or not, is left as it is; one named otherwise is
/// refused, never taken away.
///
/// # Errors
///
/// [`Error::Foreign`] where an index at its handle is named otherwise;
/// [`Error::Tpm`] where the TPM refused -- the owner's authorization not
/// the one given, its NV memory full.
pub fn define(
    tpm: &mut Tpm,
    parent: &StorageParent,
    index: NvIndex,
    policy: &[u8],
) -> Result<(), Error> {
    if let Some(found) = tpm.nv_found(index)? {
        return if found.name == index.name(policy, true) || found.name == index.name(policy, false)
        {
            Ok(())
        } else {
            Err(Error::Foreign {
                index,
                found: found.name,
            })
        };
    }
    tpm.nv_define(parent.handle(), index, policy)?;
    Ok(())
}

/// The Name of `index`, defined with `policy`, as the TPM holds it now:
/// written or never written.
fn present(tpm: &mut Tpm, index: NvIndex, policy: &[u8]) -> Result<Vec<u8>, Error> {
    let found = tpm.nv_found(index)?.ok_or(Error::Missing(index))?;
    if found.name == index.name(policy, true) || found.name == index.name(policy, false) {
        Ok(found.name)
    } else {
        Err(Error::Foreign {
            index,
            found: found.name,
        })
    }
}

/// The write policy of the record of the last version proven
/// ([`NvIndex::Proven`], decision 0094): `PolicyPCR` over PCR 7 holding
/// `pcr_7`, atomos's Secure Boot state, so that only a start of atomos's
/// writes it. Not yet the `PolicyOR` with atomos Setup's own branch,
/// `PolicySecret` by the owner hierarchy (decision 0094 as amended
/// 2026-12-26): that branch comes with the owner authorization Setup sets
/// and escrows (roadmap M4.64) -- with the owner's authorization empty, as
/// it is until then, any system the firmware starts would satisfy it and
/// write the record lower.
#[must_use]
pub fn proven_policy(pcr_7: &[u8; 32]) -> [u8; 32] {
    tpm_policy::pcr(&[0; 32], &BTreeMap::from([(Pcr::SECURE_BOOT, *pcr_7)]))
}

/// The steps the record of the last version proven is written by
/// ([`proven_policy`]): PCR 7 as it is, which holds where it is the value
/// the policy was worked out of.
#[must_use]
pub fn proven_by_the_machine() -> Vec<Step> {
    vec![Step::Pcrs(vec![7])]
}

/// `count` written into the record of the last version proven under its
/// write policy, PCR 7 holding `pcr_7` ([`proven_policy`],
/// [`proven_by_the_machine`]): the one write of it, which the lay
/// ([`provision`]), the raise's record at run time and `atomos test`'s
/// stand-in for Setup each make. A PCR measured while its policy session
/// is open -- the kernel measuring a module it loads beside the write --
/// fails the session (`TPM_RC_PCR_CHANGED`), and the write is asked again
/// in a new one, as boundedly as a signature is
/// (`atomos_cryptography::tpm::Tpm::nv_write`). Each new session reads PCR
/// 7 again, and the record's own policy holds it to `pcr_7`, the value it
/// was defined with: a PCR 7 measured since is refused by the TPM, never
/// followed -- and said as such, the Secure Boot state changed during the
/// write, where PCR 7 now holds another value.
///
/// # Errors
///
/// [`Error::SecureBootChanged`] as above; [`Error::Missing`],
/// [`Error::Foreign`] and [`Error::Tpm`] as [`write()`], among it
/// [`binding::Error::PcrsChanged`] where a PCR was measured during every
/// session asked.
pub fn proven_written(
    tpm: &mut Tpm,
    parent: &StorageParent,
    pcr_7: &[u8; 32],
    count: u64,
) -> Result<(), Error> {
    let written = write(
        tpm,
        parent,
        Record::Proven,
        &proven_policy(pcr_7),
        &NvWriter::Policy(&proven_by_the_machine()),
        count,
    );
    match written {
        Err(Error::Tpm(binding::Error::PolicyRefused(refused))) => {
            match tpm.pcrs(&[7]).map(|now| now.first().copied()) {
                Ok(Some(now)) if now != *pcr_7 => Err(Error::SecureBootChanged {
                    index: NvIndex::Proven,
                    held: atomos_hexadecimal::encode(pcr_7),
                    now: atomos_hexadecimal::encode(now),
                }),
                // PCR 7 as it was, or unread: the TPM's refusal is the cause.
                _ => Err(Error::Tpm(binding::Error::PolicyRefused(refused))),
            }
        }
        written => written,
    }
}

/// The counter `counter` counted up to `target`, read before each count --
/// so that a count whose answer was lost is read, not counted again, and
/// the counter never passes `target` but where its first count, above every
/// count the TPM ever had, starts past it. The count it holds at the end.
/// Held to its Name once as [`held`] holds it; counted once where it was
/// never counted, and then, written, counted on in one session
/// (`atomos_cryptography::tpm::Tpm::nv_counted`): some 360 days a first
/// start counts are two TPM commands each, not two sessions and a dozen
/// commands (measurement 0522). A TPM that answers it cannot for now
/// ([`binding::Error::Busy`]: it limits its rate of NV writes) ends it: the
/// caller's next run counts on from where it stopped, as nothing here waits
/// out a while (CONTRIBUTING §5d rule 44).
///
/// # Errors
///
/// [`Error::Missing`] where the TPM holds no index at its handle,
/// [`Error::Foreign`] where the index there is named otherwise, and
/// [`Error::Tpm`] where the TPM refused, or was busy -- and
/// ([`binding::Error::Renamed`]) where the index was defined anew between
/// its look and its count.
pub fn raised(
    tpm: &mut Tpm,
    parent: &StorageParent,
    counter: Counter,
    target: u64,
) -> Result<u64, Error> {
    let index = counter.index();
    loop {
        match held(tpm, parent, index, &[])? {
            Held::Absent => return Err(Error::Missing(index)),
            Held::Written(count) if count >= target => return Ok(count),
            Held::Written(_) => {
                return Ok(tpm.nv_counted(
                    parent.handle(),
                    index,
                    &index.name(&[], true),
                    target,
                )?);
            }
            // A counter is written under no policy, and so never unbound:
            // the increment holds it to its Name and says what it is.
            Held::Unwritten | Held::Unbound => increment(tpm, parent, counter)?,
        }
    }
}

/// What the lay left in the TPM as the machine was installed
/// ([`provision`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provisioned {
    /// The minimum version's count.
    pub minimum: u64,
    /// The count of the day of the last version proven.
    pub proven: u64,
}

/// The one act on the TPM's NV indices that lays them for an installation
/// -- asked by the installed system's first start ([`first_start`]) --,
/// under the owner hierarchy by the authorization `tpm` was given:
/// every index of [`NvIndex::ALL`] defined -- one of atomos's already
/// there left as it is, one named otherwise refused --, the minimum counted
/// up to `installed`, the count of the installed version's day, so that the
/// machine is anchored from its installation, and the record of the last
/// version proven written with it under the policy of PCR 7 holding
/// `pcr_7` ([`proven_policy`]) -- which the TPM lets it write only where
/// PCR 7 holds that now: a start of the machine's own, as its first start
/// and the test's stand-in for Setup are ([`proven_written`]: a session a PCR measured
/// beside it failed asked again in a new one, boundedly). A record that
/// holds a later day is left as it is. The ledger
/// anchor and the record of its begin are defined and left unwritten: the
/// velocity brake begins the anchor once its ledger asks for it (decision
/// 0097), by its own authorization; and so is the record of the latest time
/// the machine vouches for, which the time service's steerer writes once
/// the clock is set (decision 0207); and so are the machine record's anchor
/// and the record of its begin, which the record's writer begins once the
/// record asks for it (decision 0304). Nothing at run time defines an
/// index.
///
/// **A TPM that limits its rate of NV writes is waited out, boundedly.** A
/// real TPM may answer one of the act's writes -- some 360 counts for the
/// installed version's day -- that it cannot for now (`TPM_RC_NV_RATE`, or
/// another of the warnings that ask for the command again later:
/// [`binding::Error::Busy`]). The act then waits on `clock` for the time
/// the TPM itself names before it accepts another NV write
/// (`TPM_PT_NV_WRITE_RECOVERY`, read anew each time), and is asked again
/// from where it stands: every step of it reads before it writes, so
/// nothing is done twice. The wait is bounded by progress, not by a time of
/// atomos's choosing: a TPM busy again with nothing written since its last
/// wait has had the time it asked for, and is said busy -- as it is where
/// what the act came to, or the time, does not read. As each wait follows
/// a write and the act makes finitely many, it ends.
///
/// # Errors
///
/// What [`define`], [`raised`] and [`proven_written`] refuse, a TPM busy as
/// above among it.
pub fn provision(
    tpm: &mut Tpm,
    parent: &StorageParent,
    installed: u64,
    pcr_7: &[u8; 32],
    clock: &dyn atomos_monotonic::Clock,
) -> Result<Provisioned, Error> {
    let policy = proven_policy(pcr_7);
    let mut waited = None;
    loop {
        match provisioned(tpm, parent, installed, pcr_7) {
            Err(busy @ Error::Tpm(binding::Error::Busy { .. })) => {
                // What the act came to, and the TPM's own time before it
                // takes another NV write (TPM 2.0 Part 2,
                // `TPM_PT_NV_WRITE_RECOVERY`): where either is not read,
                // the TPM's busy answer is what is said, as it is the
                // cause.
                let Ok(now) = laid(tpm, parent, &policy) else {
                    return Err(busy);
                };
                if waited.as_ref() == Some(&now) {
                    return Err(busy);
                }
                waited = Some(now);
                let Ok(recovery) = tpm.nv_write_recovery() else {
                    return Err(busy);
                };
                // The event it waits for is one the TPM never announces.
                clock.pause(recovery.unwrap_or_default());
            }
            done => return done,
        }
    }
}

/// The one call that lays atomos's NV indices in the TPM on `device`, as
/// the machine is installed: the TPM opened, its storage parent taken, PCR 7
/// read as this start holds it, and [`provision`] asked with the minimum
/// counted to `installed`, waiting on `clock`. [`first_start`] calls it --
/// the installed system's first start, and `atomos test`'s stand-in for
/// Setup at a test machine's -- and nothing else does.
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM is not reached, keeps no storage parent or
/// answers no PCR 7; what [`provision`] refuses.
pub fn lay(
    device: binding::Device,
    installed: u64,
    clock: &dyn atomos_monotonic::Clock,
) -> Result<Provisioned, Error> {
    let mut tpm = Tpm::open(device)?;
    let parent = crate::parent::take(&mut tpm)?;
    let pcr_7 = pcr_7(&mut tpm)?;
    provision(&mut tpm, &parent, installed, &pcr_7, clock)
}

/// PCR 7 as this start holds it: the TPM answers one value for the one PCR
/// asked, or refuses.
fn pcr_7(tpm: &mut Tpm) -> Result<[u8; 32], Error> {
    let unanswered = binding::Error::Refused {
        command: "TPM2_PCR_Read",
        answer: "no value for PCR 7".to_owned(),
    };
    Ok(tpm.pcrs(&[7])?.into_iter().next().ok_or(unanswered)?)
}

/// What the first start of an installation found as it was to lay atomos's
/// NV indices ([`first_start`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstStart {
    /// Laid ([`lay`]): the TPM held no index at any of atomos's handles --
    /// or as only a lay cut off before its end leaves them (`finished`):
    /// the first indices in their order and none after, or every one with
    /// the record of the last version marked good never written.
    Laid {
        /// What the lay left.
        provisioned: Provisioned,
        /// Whether it finished a lay cut off before its end.
        finished: bool,
    },
    /// The TPM holds an index at the handle of this one of atomos's -- in
    /// whatever state, or another program's: the machine was laid already,
    /// and nothing is laid over it.
    Found(NvIndex),
}

/// The one lay of atomos's NV indices at an installation's first start
/// (decision 0094 as amended 2026-12-31; the coordinator's answer (d) to
/// 03-ledgergeneration): [`lay`], with the minimum counted to `installed`,
/// where the TPM on `device` holds no index at any of atomos's handles; or
/// to finish a lay cut off before its end, as the lay defines the indices
/// in the order of [`NvIndex::ALL`] and writes the record of the last
/// version marked good last: the first indices there and none after them
/// -- a definition refused, a TPM out of room among it, or a restart --, or
/// every one there and the record never written. Anywhere else the machine
/// was laid already, and nothing is laid over what its TPM holds
/// ([`FirstStart::Found`]): an index taken away from among them stays
/// missing, as nothing at run time defines one.
///
/// **Never for a store that holds a record.** The lay defines each store's
/// anchor and leaves it never begun; only the act that makes a store begins
/// it (`crate::anchor::next`). So a mark of a first start put back beside a
/// store that holds a record -- the TPM cleared, or its indices taken away,
/// and the installation's mark laid again on the ESP, which is not signed --
/// lays the indices anew at most, and the store, anchored under a counter
/// never begun, is refused by its holder (`crate::anchor::taken`), never
/// begun over. A counter laid anew counts on from above every count the TPM
/// ever had: the minimum laid again is no lower than it was.
///
/// # Errors
///
/// What [`lay`] refuses; what opening the TPM as an anchor's holder opens
/// it refuses -- [`Error::Tpm`] where the TPM is not reached, and what
/// [`crate::parent::take`] refuses; [`Error::Tpm`] where the TPM did not
/// say what it holds at a handle, or, for a lay cut off, its PCR 7; what
/// reading the record refused but for another program's index there.
pub fn first_start(
    device: binding::Device,
    installed: u64,
    clock: &dyn atomos_monotonic::Clock,
) -> Result<FirstStart, Error> {
    // Opened as an anchor's holder opens it, the one opening of the TPM for
    // an anchor (the coordinator's ruling of 2027-01-01, coretech-r142 7
    // (a)): the lay defines every anchor's pair, the device vault's among
    // them, which is named here; the opening reads nothing of it.
    let (mut tpm, parent) = crate::anchor::OnDevice {
        device,
        anchor: crate::anchor::Anchor::DEVICE_VAULT,
    }
    .opened()?;
    let mut found = Vec::new();
    for index in NvIndex::ALL {
        if tpm.nv_found(index)?.is_some() {
            found.push(index);
        }
    }
    let first = NvIndex::ALL.get(..found.len()) == Some(found.as_slice());
    let finished = match found.first() {
        None => false,
        Some(_) if first && found.len() < NvIndex::ALL.len() => true,
        Some(_) if first && cut_off(&mut tpm, &parent)? => true,
        Some(&index) => return Ok(FirstStart::Found(index)),
    };
    drop(tpm);
    let provisioned = lay(device, installed, clock)?;
    Ok(FirstStart::Laid {
        provisioned,
        finished,
    })
}

/// Whether atomos's indices on `tpm`, every one of them there, are as a lay
/// cut off after its definitions leaves them: the record of the last version
/// marked good never written, which the lay writes last -- a restart while
/// it counted the minimum, or the record's write refused, as a TPM whose
/// PCRs were measured into during every session it was asked in refuses it.
/// No installation leaves it so otherwise: a record written is written, and
/// one taken away is missing. (Whoever holds the owner's authorization --
/// empty until 06-tpmownerauth sets it -- can define the record anew and
/// put the mark back; the record then written holds the version that runs,
/// and the minimum stays where it was.)
fn cut_off(tpm: &mut Tpm, parent: &StorageParent) -> Result<bool, Error> {
    let pcr_7 = pcr_7(tpm)?;
    match held(tpm, parent, NvIndex::Proven, &proven_policy(&pcr_7)) {
        Ok(held) => Ok(held == Held::Unwritten),
        // Another program's index: an installation's all the same.
        Err(Error::Foreign { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The file an image that holds a seat of the sites' agreement group
/// carries, and no other: what the member is told of the group, which the
/// build writes (`atomos_node::sites::SETTINGS`, this one path): what
/// tells a test image's stand-in for Setup to lay [`NvIndex::SEAT`]
/// ([`seat`]).
pub const SEAT_SETTINGS: &str = "/usr/lib/atomos/sites-member/settings";

/// The one call that lays the sites' agreement member's two indices in the
/// TPM on `device`, beside [`lay`], where the image holds a seat
/// ([`SEAT_SETTINGS`]): the TPM opened and its storage parent taken as
/// the member's anchor opens it ([`crate::anchor::OnDevice`], the one
/// opening of the TPM for an anchor), and [`seated`] asked. `atomos test`'s stand-in for Setup calls it at a test
/// machine's first start; nothing in Setup or `atomos install` does --
/// 48-sitescertificates lays the member's anchor as a line of the
/// machine's one TPM list instead (roadmap M5.30).
///
/// # Errors
///
/// [`Error::Tpm`] where the TPM is not reached; what
/// [`crate::parent::take`] refuses -- [`Error::OwnerElsewhere`] and
/// [`Error::NoStorageKey`] --; what [`seated`] refuses.
pub fn seat(device: binding::Device) -> Result<(), Error> {
    let (mut tpm, parent) = crate::anchor::OnDevice {
        device,
        anchor: crate::anchor::Anchor::MEMBER,
    }
    .opened()?;
    seated(&mut tpm, &parent)
}

/// The sites' agreement member's two indices ([`NvIndex::SEAT`]) defined
/// -- one of atomos's already there left as it is, one named otherwise
/// refused --, as a machine that holds a seat of the group is laid ([`seat`]):
/// on that machine alone, never by [`provision`], which every
/// machine's installation asks (simpler-r55 E1). Both are left unwritten:
/// the member's anchor begins its counter at its first start
/// ([`crate::anchor::Anchor::MEMBER`]). A machine given a seat after its
/// installation has neither: its anchor refuses, the index said missing,
/// and etcd never starts there without its counter.
///
/// # Errors
///
/// What [`define`] refuses.
pub fn seated(tpm: &mut Tpm, parent: &StorageParent) -> Result<(), Error> {
    for index in NvIndex::SEAT {
        define(tpm, parent, index, &[])?;
    }
    Ok(())
}

/// What the TPM holds at each index of [`NvIndex::ALL`], the record held
/// to `policy`: how far [`provision`] has come.
fn laid(tpm: &mut Tpm, parent: &StorageParent, policy: &[u8]) -> Result<Vec<Held>, Error> {
    NvIndex::ALL
        .into_iter()
        .map(|index| {
            held(
                tpm,
                parent,
                index,
                if index.policed() { policy } else { &[] },
            )
        })
        .collect()
}

/// [`provision`]'s act asked once: what a busy TPM ends where it stands.
fn provisioned(
    tpm: &mut Tpm,
    parent: &StorageParent,
    installed: u64,
    pcr_7: &[u8; 32],
) -> Result<Provisioned, Error> {
    let policy = proven_policy(pcr_7);
    for index in NvIndex::ALL {
        let policy: &[u8] = if index.policed() { &policy } else { &[] };
        define(tpm, parent, index, policy)?;
    }
    let minimum = raised(tpm, parent, Counter::Minimum, installed)?;
    let proven = match held(tpm, parent, NvIndex::Proven, &policy)? {
        Held::Written(count) if count >= installed => count,
        _ => {
            proven_written(tpm, parent, pcr_7, installed)?;
            installed
        }
    };
    Ok(Provisioned { minimum, proven })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tpm_policy::nv::NvIndex;

    use super::shaped;

    /// Verifies: REQ-TPM-22. Technique: boundary -- the public area cut at
    /// every length, and one whose policy runs past its end. Oracle:
    /// specification (TPM 2.0 Part 2, §13.6 `TPMS_NV_PUBLIC`): only a whole
    /// public area of the index's handle, algorithm, attributes and size is
    /// of its shape, whatever its policy.
    #[test]
    fn a_public_area_cut_short_is_of_no_index_s_shape() {
        let index = NvIndex::Proven;
        let whole = index.public(&[0x5a; 32], true).marshalled();
        assert!(shaped(index, &whole));
        for end in 0..whole.len() {
            assert!(!shaped(index, &whole[..end]), "cut at {end}");
        }
        let mut overlong = whole.clone();
        overlong[10..12].copy_from_slice(&[0xff, 0xff]);
        assert!(!shaped(index, &overlong));
    }

    /// Verifies: REQ-TPM-22. Technique: partition -- one field of the
    /// public area changed at a time: the handle, the name algorithm, an
    /// attribute other than `TPMA_NV_WRITTEN`, the size; and the policy,
    /// written or not. Oracle: specification (TPM 2.0 Part 2, §13.6
    /// `TPMS_NV_PUBLIC`): an index of another handle, algorithm, attribute
    /// or size is of no shape of the index's, whatever its policy and
    /// whether it was written.
    #[test]
    fn only_the_policy_and_the_written_bit_may_differ_in_the_index_s_shape() {
        let index = NvIndex::Proven;
        assert!(shaped(index, &index.public(&[], true).marshalled()));
        assert!(shaped(index, &index.public(&[7; 48], false).marshalled()));
        let whole = index.public(&[0x5a; 32], false).marshalled();
        let size = whole.len() - 2;
        for (at, field) in [
            (0, "handle"),
            (5, "name algorithm"),
            (9, "attribute"),
            (size + 1, "size"),
        ] {
            let mut other = whole.clone();
            other[at] ^= 0x01;
            assert!(!shaped(index, &other), "another {field}");
        }
    }
}
