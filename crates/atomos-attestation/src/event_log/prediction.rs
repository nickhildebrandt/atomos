// SPDX-License-Identifier: Apache-2.0

//! PCR 7 predicted: the value it will hold at the next start after a change
//! of PK, KEK, db or dbx, or after Secure Boot is switched on, worked out
//! from this start's log; the drivers and applications the log shows a
//! firmware verified; and the events of PCR 7 believed for what their types
//! say, the one gate every reader of PCR 7's policy passes
//! ([`Verified::believed`]).
//!
//! ## What PCR 7 measures (PFP section 3.3.4.8)
//!
//! Two kinds of event. **The policy's variables**: before it runs anything
//! the platform's maker did not sign, the firmware measures `SecureBoot`,
//! PK, KEK, db and dbx -- dbt and dbr where they are present, `AuditMode`
//! and `DeployedMode` where the platform is not deployed -- each an
//! `EV_EFI_VARIABLE_DRIVER_CONFIG` event whose data is the variable as
//! `UEFI_VARIABLE_DATA` and whose digest is of those data, in that order;
//! a variable it does not find, with data of no bytes; and a variable that
//! changes during the start, again. Then the separator. **The
//! authorities**: before it starts a driver or an application it verified,
//! the firmware measures the entry of db that verified it -- the
//! `EFI_SIGNATURE_DATA`, its owner and its certificate or digest -- as an
//! `EV_EFI_VARIABLE_AUTHORITY` event, once for each entry, however many
//! images it verifies. Where it validates SPDM devices, `devdb` as an
//! `EV_EFI_SPDM_DEVICE_POLICY` and the entry of it that validated one as an
//! `EV_EFI_SPDM_DEVICE_AUTHORITY`, each a `UEFI_VARIABLE_DATA` of `devdb`
//! and its digest of its data (PFP section 3.3.4.8, items 4 and 5, and
//! table 27). And where it lets its debugger be used, the action
//! `UEFI Debug Mode` ([`Verified::debug_mode`]); where it could not measure
//! at all, the separator's error form, its digest that of the value 1 in
//! place of the policy's (PFP section 3.3.2.2).
//!
//! ## PCR 7 believed
//!
//! No digest covers an event's type. The PFP's digest of a variable, an
//! action, an SPDM device's policy and authority and a separator is of the
//! event's data -- the separator's error form's of the value 1 --, an
//! image's authority's of its data or its entry, and [`Log::verify`] holds
//! each to it; so a variable's event relabelled an action keeps its digest
//! and its data, and is caught, as an action's data are text, and one
//! relabelled an SPDM event is caught, as an SPDM event's data name
//! `devdb`, which no variable of the policy and no authority of db does.
//! But relabelled a type whose digest is of something else -- a firmware
//! blob, an image, one of no type the PFP defines -- its data may be
//! anything, and the replay holds: where `SecureBoot`'s event went that
//! way, Secure Boot would seem off; where a foreign authority went that
//! way, no reader of the authorities would see it. So every reader of PCR
//! 7's policy -- the prediction, the hardware harness's claim of the boot
//! authority -- believes the events of PCR 7 only where each is a variable,
//! an authority, an SPDM device's policy or authority of `devdb`, a
//! separator of 0 or all ones, or an action of text, and refuses the
//! separator's error form as what it says: the firmware could not measure,
//! and PCR 7 holds no policy ([`Verified::believed`]).
//!
//! ## The prediction
//!
//! A change of PK, KEK, db or dbx changes its variable's event: the
//! prediction folds this start's events of PCR 7, each changed variable's
//! measured anew from its new content under the very GUID and name the
//! firmware measured it by, every other with the digest it recorded. The
//! authority events are kept -- where the change keeps each of them, and
//! that is held, not assumed. edk2 (`DxeImageVerificationLib`'s
//! `IsAllowedByDb`) tries the certificates of db in their order and ends
//! at the first that verifies an image -- measured, or, where dbx revokes
//! it by the digest of its to-be-signed part, not -- before it looks for
//! the image's digest among db's hashes, and measures the first entry that
//! matches; an unsigned image it holds to db's digests of every algorithm,
//! and measures each that matches. So an authority is the same at the next
//! start where its entry is still in db and the change alters nothing tried
//! before it: no certificate put before a certificate that verified; where
//! a digest verified, db's certificates as they were, and the same digest
//! under another owner not put before it -- edk2's
//! `IsSignatureFoundInDatabase` stops at the first entry of the digest's
//! type whose data are the digest, whoever owns it. And dbx must not revoke
//! what the firmware verified: no authority's certificate or digest in it,
//! and no
//! Authenticode digest of a driver (PCR 2) or an application (PCR 4) the
//! firmware started under Secure Boot -- PFP section 3.3.3.1 makes their
//! measurement that digest, the same digest dbx revokes an image by. Where
//! a change breaks one of those, the next start measures another
//! authority, or does not reach the component at all, and no log of this
//! start says what it will measure: the prediction is refused, naming the
//! event, rather than guessed -- a value sealed to a wrong guess opens
//! nothing.
//!
//! ## Secure Boot switched on
//!
//! A machine installed with Secure Boot off (Q-405 lets one be) has it
//! switched on by a person at the firmware's menu, or by a PK, with KEK and
//! db, put into a firmware in setup mode ([`SecureBoot::SwitchedOn`]). The
//! next start measures `SecureBoot` 1 where this one measured 0 or nothing,
//! and, after PCR 7's policy, the authorities this start's log never held:
//! the entry of db that verifies each driver and application it starts,
//! each entry once. Which one, the log does not say; the images do. So the
//! caller names the images the next start loads -- the loader on every ESP
//! of the boot set and every UKI an entry names --, each is matched to the
//! component of PCRs 2 and 4 that measured it by its Authenticode digest,
//! and the entry that verifies it, under db and dbx as the change leaves
//! them, is found as edk2 searches (the order above), by
//! [`atomos_image::signed_data::verdict`]. Its authority is measured where
//! the component was: between the events of PCR 7 the log holds, in the
//! log's order.
//!
//! Two kinds of image the firmware starts unverified, by the path the log
//! records it was loaded from: one of the firmware's own volumes (edk2's
//! `DxeImageVerificationLib` starts an image of a firmware volume as it
//! is), and the kernel systemd's stub starts from its own image, which the
//! stub loads past the firmware's verifier under Secure Boot -- it is part
//! of the UKI the firmware verified. OVMF's logs under Secure Boot hold no
//! event of the kernel (`data/ovmf`); the test laptop's log with Secure
//! Boot off holds it, and five applications of HP's firmware volume, and
//! its PCR 7 with Secure Boot on then measured one authority alone
//! (`data/laptop`). A path the log says is no evidence: where it lies, the
//! prediction misses, and what is sealed to it does not open -- the value
//! is still one only a start under Secure Boot and that db reaches.
//!
//! Refused with the switch, rather than guessed: a component the firmware
//! verifies that no image named is (an option ROM's driver, a blob, known
//! by its digest alone, [`Error::Unpresented`]); one named twice under its
//! digest with signatures the firmware judges apart, as the log does not
//! say which copy it is handed ([`Error::Ambiguous`]); one whose verifying
//! entry lies in a part of the firmware's search that is not followed -- a
//! signature atomos does not make, a chain, a digest of another algorithm
//! ([`Error::Untold`]); one the firmware refuses under the new policy, as
//! the next start then stops there ([`Error::Refused`]); and a log that
//! measured Secure Boot on already ([`Error::OnAlready`]).
//!
//! Refused as well, as the log cannot answer them:
//!
//! - PK taken away: the firmware enters setup mode, and `SecureBoot` and
//!   every authority change with it. And a PK set where there was none
//!   without Secure Boot switched on with it: whether the firmware then
//!   enforces Secure Boot is its setting's, and a machine of atomos runs
//!   under Secure Boot (Q-343).
//! - Under Secure Boot, a dbx entry other than an image's SHA-256 digest,
//!   put in or taken out: a certificate, the digest of a certificate's
//!   to-be-signed part, an image's digest of another algorithm. edk2
//!   (`IsForbiddenByDbx`) holds every certificate of the chain that signed
//!   an image against it, and the log measures no chain -- only the entry
//!   of db at its end -- nor any digest but SHA-256's.
//! - Under Secure Boot, a db entry of a digest of another algorithm than
//!   SHA-256, or the SHA-256 digest of a component loaded that db did not
//!   hold: either may be measured as one more authority.
//! - An authority of another verifier than the firmware's db (shim's),
//!   whose search is its own; and one entry measured twice, which edk2
//!   never does.
//! - Under Secure Boot, db that gains an entry or dbx that loses one,
//!   unless the caller vouches for what the next start loads
//!   ([`Components::Vouched`]): a component the firmware refused at this
//!   start is in no log of it, and may start and be measured at the next;
//!   and an image of two signatures may be verified by an added entry
//!   through the signature the log's authority did not verify.
//! - Under Secure Boot, a component verified and no authority of db
//!   measured: no firmware that measures as the PFP says writes that log.
//! - A log of PCR 7 not believed ([`Verified::believed`]): an event of a
//!   type its digest does not bind to its data, an SPDM event of another
//!   variable than `devdb`, or the separator's error form.
//! - A log that does not prove Secure Boot's state, which is never taken to
//!   be on unproven: no measurement of `SecureBoot`, two, a value other
//!   than 0 or 1 (no bytes, where the variable is missing, is 0), or an
//!   authority measured where it was 0. Under Secure Boot means
//!   `SecureBoot` measured as 1: an authority alone proves nothing, as an
//!   action's text relabelled an authority holds its digest.
//!
//! Which events of PCRs 2 and 4 are components, the log's types do not
//! prove either: a digest there is of an image or a blob, so a driver
//! relabelled a firmware blob hides from dbx's check. Every event there but
//! a separator of 0 or all ones and an action of text is held to be one
//! ([`Verified::loaded`]); a blob whose digest dbx names is refused with
//! the drivers.
//!
//! A prediction is made only from a log held to the TPM's values
//! ([`Log::verify`], [`Verified`]), of PCR 7 and of PCRs 2 and 4, whose
//! components dbx may revoke: a log whose firmware extended a PCR without
//! recording it, or a forged one, predicts nothing.
//!
//! The prediction assumes the next start starts what this one did, in the
//! same order, from the same firmware: what the change alters is the one
//! difference.

use std::collections::{BTreeMap, BTreeSet};

use atomos_cryptography::digest::{Standard, standard};
use atomos_image::gpt::Guid;
use atomos_image::load_option::{
    self, FIRMWARE_FILE, FIRMWARE_VOLUME, HARDWARE, MEDIA, MEMORY_MAPPED, Node, VENDOR,
};
use atomos_image::pcr::{SECURE_BOOT_PCR, extend};
use atomos_image::signature_list::{
    self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, Signature, X509,
};
use atomos_image::signed_data::{Presented, Rejection, Untold, Verdict, verdict};

use super::replay::Verified;
use super::variable::{self, Variable};
use super::{DEBUG_MODE, DEVICE_DATABASE, DEVICE_SECURITY_DATABASE, Event, Kind, Log};

/// How many bytes an entry's owner takes, before its certificate or digest
/// (UEFI 2.11, section 32.4.1, `EFI_SIGNATURE_DATA`).
const OWNER: usize = 16;

/// The PCR a driver loaded from outside the platform's firmware is measured
/// into, an option ROM's among them (PFP table 1).
const DRIVER_PCR: u32 = 2;

/// The PCR an application the boot manager starts is measured into (PFP
/// table 1).
const APPLICATION_PCR: u32 = 4;

/// The variable that says whether the firmware verifies what it starts
/// (UEFI 2.11, section 3.3).
const SECURE_BOOT: &str = "SecureBoot";

/// How many bytes of an image's load event come before the device path it
/// was loaded from: where it lay in memory, how long it is there, its link
/// time address and the path's length, each eight bytes (PFP section
/// 10.2.3, `UEFI_IMAGE_LOAD_EVENT`).
const IMAGE_LOAD_EVENT: usize = 32;

/// The vendor node systemd's stub names the kernel it starts from its own
/// image by, `55c5d1f8-04cd-46b5-8a20-e56cbb3052d0` (systemd's
/// `STUB_PAYLOAD_GUID`), as stored.
const STUB_PAYLOAD: Guid = Guid::stored([
    0xf8, 0xd1, 0xc5, 0x55, 0xcd, 0x04, 0xb5, 0x46, 0x8a, 0x20, 0xe5, 0x6c, 0xbb, 0x30, 0x52, 0xd0,
]);

/// Whether `event` is a separator of 0 or all ones, or an action of text:
/// of the types a firmware measures into PCRs 2, 4 and 7, those whose
/// digest, which [`Log::verify`] held to their data, binds what they are.
/// A separator's data are four bytes of one value (PFP section 3.3.2), an
/// action's an ASCII string (PFP table 27); an image's Authenticode digest
/// is of bytes that are no text, and a variable's `UEFI_VARIABLE_DATA` is
/// no text either, so neither can stand behind them. Every other type's
/// digest is of what the data describe -- an image, a blob --, so nothing
/// but the log's word says what it is; and the error separator's, of the
/// value 1, says the firmware measured nothing, which no event of PCRs 2,
/// 4 and 7 is taken to be.
fn inert(event: &Event) -> bool {
    match event.kind {
        Kind::Separator => !event.is_measurement_error(),
        Kind::EfiAction => event.data.iter().all(|byte| (0x20..=0x7e).contains(byte)),
        _ => false,
    }
}

/// One of the variables of Secure Boot's policy a change replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    /// PK, the platform key.
    PlatformKey,
    /// KEK, the keys that may change db and dbx.
    KeyExchangeKeys,
    /// db, the signatures the firmware allows.
    Allowed,
    /// dbx, the signatures it forbids.
    Forbidden,
}

impl Database {
    /// Its variable's name, as the firmware names it: `PK`, `KEK`, `db`
    /// or `dbx`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::PlatformKey => "PK",
            Self::KeyExchangeKeys => "KEK",
            Self::Allowed => "db",
            Self::Forbidden => "dbx",
        }
    }

    /// Its variable's vendor: `EFI_GLOBAL_VARIABLE` for PK and KEK,
    /// `EFI_IMAGE_SECURITY_DATABASE_GUID` for db and dbx.
    #[must_use]
    pub fn vendor(self) -> Guid {
        match self {
            Self::PlatformKey | Self::KeyExchangeKeys => GLOBAL_VARIABLE,
            Self::Allowed | Self::Forbidden => IMAGE_SECURITY_DATABASE,
        }
    }

    /// The four, in the order the firmware measures them.
    const ALL: [Self; 4] = [
        Self::PlatformKey,
        Self::KeyExchangeKeys,
        Self::Allowed,
        Self::Forbidden,
    ];
}

/// Secure Boot's state at the next start, as the change leaves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureBoot<'a> {
    /// As this start's log measured it.
    Kept,
    /// Switched on where this start's log measured it off: at the
    /// firmware's menu, or with a PK put into a firmware in setup mode. The
    /// next start measures `SecureBoot` 1, and after PCR 7's policy the
    /// entry of db that verifies each driver and application it starts --
    /// each of `loaded`, the images the next start loads, by their
    /// Authenticode digests: the loader on every ESP of the boot set and
    /// every UKI an entry names, every copy of one digest held to db and
    /// dbx ([`Error::Ambiguous`]). [`Components`] is not read with it: what
    /// it vouches for judges the authorities a start under Secure Boot
    /// measured, and a log of Secure Boot off measured none.
    SwitchedOn {
        /// The images the next start loads, each as its firmware holds it
        /// to db and dbx.
        loaded: &'a [Presented],
    },
}

/// A variable's new content: what `GetVariable()` will give for it at the
/// next start -- its signature lists, as `atomos_image::signature_list`
/// reads them; no bytes for a variable that will be gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The variable.
    pub database: Database,
    /// Its content after the change.
    pub content: Vec<u8>,
}

/// Why no value of PCR 7 after a change can be predicted from a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A PCR the prediction reads was not held to the TPM's value when the
    /// log was verified: PCR 7, whose events it folds, or PCR 2 or 4,
    /// whose components a change of dbx may revoke.
    #[error("PCR {pcr} was not held to the TPM's value: the log's events of it are its word alone")]
    Unverified {
        /// The PCR.
        pcr: u32,
    },
    /// The change names one variable twice.
    #[error("the change replaces {} twice", .database.word())]
    Repeated {
        /// The variable.
        database: Database,
    },
    /// The log holds no measurement of a changed variable in PCR 7.
    #[error(
        "the log holds no measurement of {} in PCR 7, so where its new content is measured is not \
         known",
        .database.word()
    )]
    Unmeasured {
        /// The variable.
        database: Database,
    },
    /// The log measures a variable twice in PCR 7: the firmware measured
    /// it again after it changed during the start (PFP section 3.3.4.8),
    /// and which measurement the next start keeps is not known.
    #[error("event {event} measures {} a second time in PCR 7", .database.word())]
    Remeasured {
        /// The variable.
        database: Database,
        /// The second event.
        event: usize,
    },
    /// An event of PCR 7 the prediction measures anew or reads holds no
    /// variable as the PFP measures one: its data are no
    /// `UEFI_VARIABLE_DATA`. (That its digest is of its data, [`Log::verify`]
    /// held.)
    #[error(
        "event {event} of PCR 7 holds no variable as the PFP measures one: what the firmware \
         measures in its place is not known"
    )]
    Unrecomputable {
        /// The event.
        event: usize,
    },
    /// A signature database, as the log measured it or as the change gives
    /// it, is no run of signature lists.
    #[error(
        "{} is no run of EFI_SIGNATURE_LISTs: {}",
        .database.word(),
        if *.measured { "as the log measured it" } else { "as the change gives it" }
    )]
    Unreadable {
        /// The variable.
        database: Database,
        /// Whether its content in the log, rather than the change's.
        measured: bool,
    },
    /// The change takes PK away, and the firmware enters setup mode; or
    /// sets a PK where there is none and does not switch Secure Boot on
    /// with it ([`SecureBoot::SwitchedOn`]), where whether the firmware
    /// then enforces Secure Boot is its setting's, which no log of this
    /// start shows.
    #[error(
        "the change {} PK: the firmware changes its mode, and what PCR 7 then measures is no log's \
         of this start",
        if *.set { "sets a" } else { "takes away the" }
    )]
    ModeChange {
        /// Whether it sets one, rather than takes it away.
        set: bool,
    },
    /// The change switches Secure Boot on, and the log measured it on.
    #[error("the change switches Secure Boot on, and event {event} measured it on already")]
    OnAlready {
        /// The measurement of `SecureBoot`.
        event: usize,
    },
    /// The change switches Secure Boot on and leaves no PK: a firmware in
    /// setup mode enforces nothing, and measures `SecureBoot` 0.
    #[error(
        "the change switches Secure Boot on and leaves no PK: a firmware in setup mode enforces \
         nothing"
    )]
    Keyless,
    /// Secure Boot switched on, the firmware verifies a component the log
    /// shows it started, and none of the images the caller named is it: of
    /// a component known by its digest alone -- an option ROM's driver, a
    /// blob -- which entry of db verifies it, or whether one does, is not
    /// known.
    #[error(
        "event {event} measured a component the firmware verifies once Secure Boot is on, and no \
         image named for the next start is it: which entry of db verifies it is not known"
    )]
    Unpresented {
        /// The component's event.
        event: usize,
    },
    /// Secure Boot switched on, what the firmware makes of a component
    /// lies in a part of its search that is not followed
    /// ([`atomos_image::signed_data::verdict`]).
    #[error(
        "event {event} measured a component whose verifying entry of db, once Secure Boot is on, \
         is not told"
    )]
    Untold {
        /// The component's event.
        event: usize,
        /// Why not.
        #[source]
        why: Untold,
    },
    /// Secure Boot switched on, the firmware refuses a component this
    /// start started: the next start stops there, or starts another.
    #[error(
        "event {event} measured a component the firmware refuses once Secure Boot is on: {}",
        match .why {
            Rejection::Revoked => "dbx revokes it",
            Rejection::Unallowed => "no entry of db verifies it",
        }
    )]
    Refused {
        /// The component's event.
        event: usize,
        /// Why.
        why: Rejection,
    },
    /// Secure Boot switched on, images named for the next start share the
    /// Authenticode digest a component of this start was measured by, and
    /// the firmware judges their signatures apart -- verified by another
    /// entry of db, or one verified and another refused or not told: the
    /// digest leaves the signature out, and which copy the firmware is
    /// handed (the loader of one ESP re-signed, its mirror's not) is not
    /// known.
    #[error(
        "event {event} measured a component the images named for the next start hold under one \
         digest with signatures the firmware judges apart: which of them it verifies is not known"
    )]
    Ambiguous {
        /// The component's event.
        event: usize,
    },
    /// An authority the log measured is in no list of db as the log
    /// measured db.
    #[error("event {event} measures an authority that db, as the log measured it, does not hold")]
    AuthorityUnknown {
        /// The authority's event.
        event: usize,
    },
    /// The change takes out of db the entry that verified a component.
    #[error(
        "the change takes the entry of event {event} out of db: the component it verified is \
         verified by another entry or by none at the next start"
    )]
    AuthorityLeaves {
        /// The authority's event.
        event: usize,
    },
    /// The change alters what the firmware tries before the entry that
    /// verified a component: puts an entry there, or, where a digest
    /// verified it, alters db's certificates at all -- edk2 ends its search
    /// at the first certificate that verifies, measured or not, even one
    /// dbx revokes by its to-be-signed part's digest.
    #[error(
        "the change alters what the firmware tries in db before the entry of event {event}: \
         another entry may verify that component instead"
    )]
    AuthorityPreceded {
        /// The authority's event.
        event: usize,
    },
    /// The change puts into dbx a component the firmware verified, or the
    /// entry that verified one: the next start does not start it.
    #[error(
        "the change puts what event {event} measured into dbx: the firmware refuses it at the \
         next start"
    )]
    Revoked {
        /// The event.
        event: usize,
    },
    /// The change alters, under Secure Boot, an entry whose effect the log
    /// does not show: puts into dbx or takes out of it an entry other than
    /// an image's SHA-256 digest -- a certificate, a certificate's digest,
    /// an image's digest of another algorithm, which revoke through chains
    /// and digests the log does not measure -- or puts into db a digest of
    /// another algorithm than SHA-256, which edk2 holds an unsigned image
    /// to under each algorithm and measures where it matches.
    #[error(
        "the change alters {} by an entry other than a certificate of db or an image's SHA-256 \
         digest: what it verifies or revokes, the log does not say",
        .database.word()
    )]
    Unjudged {
        /// The variable.
        database: Database,
    },
    /// The change lets the firmware start more under Secure Boot -- puts an
    /// entry into db, or takes one out of dbx -- and the caller does not
    /// vouch that the next start loads only what this one did
    /// ([`Components::Vouched`]): a component the firmware refused at this
    /// start, which no log of it measured, may start and be measured.
    #[error(
        "the change lets {} allow more than it did: what the next start loads beyond what this one \
         loaded is not known",
        .database.word()
    )]
    Widened {
        /// The variable.
        database: Database,
    },
    /// The firmware verified a component under Secure Boot, and the log
    /// measured no entry of db as its authority: the log is no firmware's
    /// that measures as the PFP says, and what the change does to the
    /// next start's authorities is not known.
    #[error(
        "event {event} measured a component the firmware verified, and the log measures no entry \
         of db that verified one"
    )]
    Unauthorized {
        /// The component's event.
        event: usize,
    },
    /// The change puts into db the SHA-256 digest of a component the
    /// firmware loaded, which db did not hold: edk2 measures each entry of
    /// db that holds an unsigned image's digest, of every algorithm, so the
    /// next start may measure it as one more authority.
    #[error(
        "the change puts into db the digest of the component of event {event}: the firmware may \
         measure it as an authority as well"
    )]
    AuthorityAdded {
        /// The component's event.
        event: usize,
    },
    /// The log measures an authority of another verifier than the
    /// firmware's db -- shim's own certificate or `MokList`, which shim
    /// searches in an order of its own.
    #[error(
        "event {event} measures an authority of another verifier than the firmware's db, whose \
         search a change of db or dbx may alter"
    )]
    Foreign {
        /// The authority's event.
        event: usize,
    },
    /// The log measures one entry of db twice as an authority: edk2
    /// measures each entry once, so another verifier measured it, in a
    /// search the prediction does not hold.
    #[error("event {event} measures an entry of db a second time as an authority")]
    AuthorityRepeated {
        /// The second event.
        event: usize,
    },
    /// An event of PCR 7 is of a type its digest does not bind to its
    /// data -- no variable, authority, SPDM event, separator of 0 or all
    /// ones, or action of text -- or an SPDM event whose data name another
    /// variable than `devdb`. No digest covers an event's type, and where
    /// the digest is not of the data either, or the data are not what the
    /// type says, the event may be a variable of the policy, or an
    /// authority, whose type, or type and data, were replaced.
    #[error(
        "event {event} of PCR 7 is of a type its digest does not bind to its data, or its data \
         are not what its type says: it may be a variable of the policy or an authority, \
         relabelled"
    )]
    Unbelieved {
        /// The event.
        event: usize,
    },
    /// PCR 7 holds the separator's error form: the firmware could not make
    /// a measurement and capped the PCRs 0 to 7 with the value 1 (PFP
    /// section 3.3.2.2), so PCR 7 records no policy that can be judged.
    #[error(
        "event {event} of PCR 7 is the firmware's measurement error, the separator's error form \
         (PFP section 3.3.2.2): the firmware could not measure, and PCR 7 records no policy"
    )]
    MeasurementError {
        /// The separator.
        event: usize,
    },
    /// The log measures no `SecureBoot` in PCR 7, which every firmware
    /// that measures as the PFP says does: whether the firmware verified
    /// what it started is not proven, and is not taken to be so.
    #[error(
        "the log measures no SecureBoot in PCR 7: whether the firmware verified what it started is \
         not proven"
    )]
    SecureBootUnmeasured,
    /// An event leaves `SecureBoot`'s state unproven: a second measurement
    /// of it, a value other than 0 or 1, or an authority measured where it
    /// was 0, which no firmware that verifies nothing measures.
    #[error(
        "event {event} leaves SecureBoot unproven: a second measurement of it, a value other than \
         0 or 1, or an authority where it was 0"
    )]
    SecureBootUnproven {
        /// The event.
        event: usize,
    },
}

/// What the caller knows of the components the next start loads, beyond
/// what the log says of this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Components {
    /// Nothing more: the log's. A change that lets the firmware start more
    /// than it did is refused ([`Error::Widened`]).
    Unknown,
    /// The caller vouches that the next start loads the very drivers and
    /// applications this one did ([`Verified::loaded`]), in the same order, and
    /// none besides -- none the firmware refused at this start -- and that
    /// each carries one signature at most: as a machine that starts the
    /// boot loader and the system atomos signed, and no option ROM, does.
    /// edk2 measures the entry that verifies an image's first signature
    /// that verifies, so a second signature could be verified by an entry
    /// a change adds, before the one the log measured.
    Vouched,
}

/// A driver or an application the log may show the firmware loaded from
/// outside itself: an option ROM's driver, a boot loader -- or any event of
/// PCR 2 or 4 but a separator of 0 or all ones and an action of text, as no
/// digest there binds the event's type: a driver labelled a firmware blob
/// replays as the driver did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// The event's index among the log's events.
    pub event: usize,
    /// The PCR it was measured into: 2 for a driver, 4 for an application.
    pub pcr: u32,
    /// Its type, as the log says it.
    pub kind: Kind,
    /// Its Authenticode SHA-256 digest (PFP section 3.3.3.1): what a db or
    /// dbx entry of `EFI_CERT_SHA256_GUID` names it by.
    pub authenticode: [u8; 32],
}

/// A variable of PCR 7's policy as the log measured it.
struct Measured {
    /// The event.
    event: usize,
    /// What it measured.
    variable: Variable,
}

/// `SecureBoot` as the log measured it, once.
struct State {
    /// The event.
    event: usize,
    /// What it measured.
    variable: Variable,
    /// Whether it measured 1.
    on: bool,
}

/// Every entry of `lists`, in the order the firmware tries them: each its
/// list's type, and its owner's bytes followed by its data, as an
/// authority's event measures the entry.
fn entries(lists: &[List]) -> Vec<(Guid, Vec<u8>)> {
    lists
        .iter()
        .flat_map(|list| {
            list.signatures
                .iter()
                .map(|signature| (list.kind, entry_bytes(signature)))
        })
        .collect()
}

/// An entry as an authority's event measures it: its owner's bytes
/// followed by its data.
fn entry_bytes(signature: &Signature) -> Vec<u8> {
    let mut entry = signature.owner.bytes().to_vec();
    entry.extend(&signature.data);
    entry
}

/// What `database` holds at the next start: the content `changes` give it,
/// or else what the log measured.
///
/// # Errors
///
/// [`Error::Unmeasured`] where the change gives none and the log measured
/// none in PCR 7: what the firmware measures is not known.
fn after<'a>(
    measured: &'a [Option<Measured>; 4],
    changes: &'a [Change],
    database: Database,
) -> Result<&'a [u8], Error> {
    match changed(changes, database) {
        Some(content) => Ok(content),
        None => measured[index_of(database)]
            .as_ref()
            .map(|held| &held.variable.data[..])
            .ok_or(Error::Unmeasured { database }),
    }
}

/// For each entry of `new`, the furthest place in `old` that a
/// certificate tried before it holds first: `old`'s length for one `old`
/// does not hold, `None` where no certificate is tried before it. A
/// certificate of `old` at `at` was tried after every certificate it now
/// follows where that place is below `at`, as an entry is in the set of
/// those tried before `at` exactly where it is first held below `at`.
fn certificates_before(old: &[(Guid, Vec<u8>)], new: &[(Guid, Vec<u8>)]) -> Vec<Option<usize>> {
    let mut first: BTreeMap<&[u8], usize> = BTreeMap::new();
    for (at, held) in old.iter().enumerate() {
        first.entry(&held.1[..]).or_insert(at);
    }
    let mut furthest = None;
    new.iter()
        .map(|held| {
            let before = furthest;
            if held.0 == X509 {
                let at = first.get(&held.1[..]).copied().unwrap_or(old.len());
                furthest = Some(furthest.map_or(at, |most: usize| most.max(at)));
            }
            before
        })
        .collect()
}

/// The entries of `entries` that `others` do not hold, each its list's
/// type and its owner and data.
fn added<'a>(
    entries: &'a [(Guid, Vec<u8>)],
    others: &[(Guid, Vec<u8>)],
) -> Vec<&'a (Guid, Vec<u8>)> {
    let others: BTreeSet<([u8; 16], &[u8])> = others
        .iter()
        .map(|(kind, entry)| (kind.bytes(), &entry[..]))
        .collect();
    entries
        .iter()
        .filter(|(kind, entry)| !others.contains(&(kind.bytes(), &entry[..])))
        .collect()
}

/// The certificates among `entries`, in order.
fn certificates(entries: &[(Guid, Vec<u8>)]) -> impl Iterator<Item = &[u8]> {
    entries
        .iter()
        .filter(|held| held.0 == X509)
        .map(|held| &held.1[..])
}

/// What `entries` of dbx revoke: each entry's list type, by its bytes, and
/// data, whoever owns it.
fn revoked(entries: &[(Guid, Vec<u8>)]) -> BTreeSet<([u8; 16], &[u8])> {
    entries
        .iter()
        .map(|(kind, entry)| (kind.bytes(), &entry[OWNER.min(entry.len())..]))
        .collect()
}

/// db and dbx as the log measured them and as the change leaves them, each
/// its entries in the order the firmware tries them.
struct Databases {
    /// db before.
    old: Vec<(Guid, Vec<u8>)>,
    /// db after.
    new: Vec<(Guid, Vec<u8>)>,
    /// dbx before.
    was_forbidden: Vec<(Guid, Vec<u8>)>,
    /// dbx after.
    forbidden: Vec<(Guid, Vec<u8>)>,
}

/// The content `changes` give `database`, where they replace it.
fn changed(changes: &[Change], database: Database) -> Option<&[u8]> {
    changes
        .iter()
        .find(|change| change.database == database)
        .map(|change| &change.content[..])
}

/// `database`'s place in [`Database::ALL`].
fn index_of(database: Database) -> usize {
    match database {
        Database::PlatformKey => 0,
        Database::KeyExchangeKeys => 1,
        Database::Allowed => 2,
        Database::Forbidden => 3,
    }
}

impl Verified<'_> {
    /// The drivers and applications the firmware loaded from outside
    /// itself and measured: every `EV_EFI_BOOT_SERVICES_DRIVER` and
    /// `EV_EFI_RUNTIME_SERVICES_DRIVER` of PCR 2, and every
    /// `EV_EFI_BOOT_SERVICES_APPLICATION` of PCR 4, in the log's order,
    /// each with its Authenticode digest -- and with them every other event
    /// of PCRs 2 and 4 but a separator of 0 or all ones and an action of
    /// text. A digest there is of an image or a blob, never of the event's
    /// data or type, so a driver relabelled replays the same: what the log
    /// alone says it is, is not believed.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 2 or 4 was not held to the TPM's
    /// value.
    pub fn loaded(&self) -> Result<Vec<Loaded>, Error> {
        self.held_all(&[DRIVER_PCR, APPLICATION_PCR])?;
        Ok(self.components())
    }

    /// That the TPM's value of every one of `pcrs` was held to the log.
    fn held_all(&self, pcrs: &[u32]) -> Result<(), Error> {
        match pcrs.iter().find(|pcr| !self.held(**pcr)) {
            Some(pcr) => Err(Error::Unverified { pcr: *pcr }),
            None => Ok(()),
        }
    }

    /// That every event of PCR 7 is believed for what its type says: a
    /// variable, an authority, an `EV_NO_ACTION`, an SPDM device's policy
    /// or authority whose data are a variable of `devdb`, a separator of 0
    /// or all ones, or an action of text -- the one gate of PCR 7 that the
    /// prediction and every other reader of its policy pass (the module's
    /// documentation).
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 7 was not held to the TPM's value;
    /// [`Error::MeasurementError`] naming the separator of the error form
    /// and [`Error::Unbelieved`] naming an event of another type, whichever
    /// comes first in the log.
    pub fn believed(&self) -> Result<(), Error> {
        self.held_all(&[SECURE_BOOT_PCR.into()])?;
        for (event, measured) in self.log.secure_boot_events() {
            if measured.is_measurement_error() {
                return Err(Error::MeasurementError { event });
            }
            let believed = match measured.kind {
                Kind::NoAction | Kind::VariableDriverConfiguration | Kind::VariableAuthority => {
                    true
                }
                Kind::SpdmDevicePolicy | Kind::SpdmDeviceAuthority => {
                    variable::read(&measured.data)
                        .is_ok_and(|held| held.is(DEVICE_SECURITY_DATABASE, DEVICE_DATABASE))
                }
                _ => inert(measured),
            };
            if !believed {
                return Err(Error::Unbelieved { event });
            }
        }
        Ok(())
    }

    /// The event of PCR 7 that measured the firmware's debug mode, where
    /// one did: the action `UEFI Debug Mode`, which a firmware measures
    /// before it lets its debugger be used (PFP section 3.3.4.8) -- a state
    /// in which what the firmware runs is the debugger's to change, and
    /// which whatever is sealed to this PCR 7 is sealed to. An action's
    /// digest is of its text, which [`Log::verify`] held: the event is what
    /// it says. A state to warn of, never to refuse by itself
    /// (D-20261223-0423-2).
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 7 was not held to the TPM's value.
    pub fn debug_mode(&self) -> Result<Option<usize>, Error> {
        self.held_all(&[SECURE_BOOT_PCR.into()])?;
        Ok(self
            .log
            .secure_boot_events()
            .find(|(_, event)| event.kind == Kind::EfiAction && event.data == DEBUG_MODE)
            .map(|(index, _)| index))
    }

    /// [`Self::loaded`], held or not.
    fn components(&self) -> Vec<Loaded> {
        self.log
            .events
            .iter()
            .zip(self.extensions.iter().copied())
            .enumerate()
            .filter_map(|(index, (event, extension))| {
                let authenticode = extension?.digest;
                (matches!(event.pcr, DRIVER_PCR | APPLICATION_PCR) && !inert(event)).then_some(
                    Loaded {
                        event: index,
                        pcr: event.pcr,
                        kind: event.kind,
                        authenticode,
                    },
                )
            })
            .collect()
    }

    /// The value PCR 7 of the SHA-256 bank holds at the next start, after
    /// `changes` replace their variables' contents and `secure_boot` leaves
    /// Secure Boot's state, where this start measured what the log says.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 2, 4 or 7 was not held to the TPM's
    /// value; [`Error`], naming the variable or the event, where the log,
    /// the change, what `components` vouches for and, with Secure Boot
    /// switched on, the images `secure_boot` names leave the next start's
    /// PCR 7 unknown (the module's documentation says which).
    pub fn predicted(
        &self,
        changes: &[Change],
        components: Components,
        secure_boot: SecureBoot<'_>,
    ) -> Result<[u8; 32], Error> {
        self.held_all(&[DRIVER_PCR, APPLICATION_PCR, SECURE_BOOT_PCR.into()])?;
        let log = self.log;
        for (index, change) in changes.iter().enumerate() {
            if changes[..index]
                .iter()
                .any(|earlier| earlier.database == change.database)
            {
                return Err(Error::Repeated {
                    database: change.database,
                });
            }
        }
        let measured = log.policy()?;
        self.believed()?;
        let state = log.secure_boot()?;
        let switched = match secure_boot {
            SecureBoot::Kept => None,
            SecureBoot::SwitchedOn { .. } if state.on => {
                return Err(Error::OnAlready { event: state.event });
            }
            SecureBoot::SwitchedOn { loaded } => Some(loaded),
        };
        for change in changes {
            let database = change.database;
            let held = measured[index_of(change.database)]
                .as_ref()
                .ok_or(Error::Unmeasured { database })?;
            signature_list::read(&change.content).map_err(|_| Error::Unreadable {
                database,
                measured: false,
            })?;
            let set = held.variable.data.is_empty();
            if change.database == Database::PlatformKey
                && set != change.content.is_empty()
                && !(set && switched.is_some())
            {
                return Err(Error::ModeChange { set });
            }
        }
        if changed(changes, Database::Allowed).is_some()
            || changed(changes, Database::Forbidden).is_some()
        {
            log.authorities_kept(&measured, changes, components, &self.components(), state.on)?;
        }
        let authorities = match switched {
            Some(loaded) => {
                if after(&measured, changes, Database::PlatformKey)?.is_empty() {
                    return Err(Error::Keyless);
                }
                self.authorities_derived(&measured, changes, loaded)?
            }
            None => BTreeMap::new(),
        };
        let mut pcr = [0; 32];
        for (index, extension) in self.extensions.iter().copied().enumerate() {
            if let Some(authority) = authorities.get(&index) {
                pcr = extend(&pcr, authority);
            }
            let Some(extension) =
                extension.filter(|extension| extension.pcr == usize::from(SECURE_BOOT_PCR))
            else {
                continue;
            };
            let switched_on = (switched.is_some() && index == state.event).then(|| Variable {
                data: vec![1],
                ..state.variable.clone()
            });
            let remeasured = switched_on
                .or_else(|| {
                    Database::ALL.into_iter().find_map(|database| {
                        let held = measured[index_of(database)]
                            .as_ref()
                            .filter(|held| held.event == index)?;
                        let content = changed(changes, database)?;
                        Some(Variable {
                            data: content.to_vec(),
                            ..held.variable.clone()
                        })
                    })
                })
                .map(|variable| standard(Standard::TcgPcClientEvent, &variable.bytes()));
            pcr = extend(&pcr, &remeasured.unwrap_or(extension.digest));
        }
        Ok(pcr)
    }

    /// The authorities the next start measures once Secure Boot is switched
    /// on, each its digest by the event of the component it verifies: for
    /// every component of PCRs 2 and 4 the firmware verifies, the entry of
    /// db, as `changes` leave it, that verifies the ones of `loaded` it is
    /// -- every copy of its digest, judged alike -- held to dbx as
    /// `changes` leave it; each entry once, at the first component it
    /// verifies, as edk2 measures it.
    fn authorities_derived(
        &self,
        measured: &[Option<Measured>; 4],
        changes: &[Change],
        loaded: &[Presented],
    ) -> Result<BTreeMap<usize, [u8; 32]>, Error> {
        // A change's content was read before: what fails to read here is
        // what the log measured.
        let lists = |database: Database| {
            signature_list::read(after(measured, changes, database)?).map_err(|_| {
                Error::Unreadable {
                    database,
                    measured: true,
                }
            })
        };
        let allowed = lists(Database::Allowed)?;
        let forbidden = lists(Database::Forbidden)?;
        let mut measured_once = BTreeSet::new();
        let mut authorities = BTreeMap::new();
        for component in self.components() {
            if !verified_at_all(&self.log.events[component.event]) {
                continue;
            }
            let event = component.event;
            // Every image of the digest: the log names none of their
            // signatures, so they are all judged, and must be judged alike.
            let mut copies = loaded
                .iter()
                .filter(|image| image.authenticode == component.authenticode)
                .map(|image| verdict(image, &allowed, &forbidden));
            let judged = copies.next().ok_or(Error::Unpresented { event })?;
            if copies.any(|other| other != judged) {
                return Err(Error::Ambiguous { event });
            }
            match judged {
                Ok(Verdict::Verified { entry, .. }) => {
                    let data = entry_bytes(entry);
                    if measured_once.insert(data.clone()) {
                        let authority =
                            Variable::new(IMAGE_SECURITY_DATABASE, Database::Allowed.word(), data);
                        authorities.insert(
                            event,
                            standard(Standard::TcgPcClientEvent, &authority.bytes()),
                        );
                    }
                }
                Ok(Verdict::Refused(why)) => return Err(Error::Refused { event, why }),
                Err(why) => return Err(Error::Untold { event, why }),
            }
        }
        Ok(authorities)
    }
}

/// Whether the firmware verifies under Secure Boot the image whose loading
/// `event` measured, by the path the log says it was loaded from: every
/// image but one of the firmware's own volumes -- edk2's
/// `DxeImageVerificationLib` starts an image of a firmware volume
/// unverified -- and the kernel systemd's stub starts from its own image,
/// which the stub loads past the firmware's verifier once Secure Boot is
/// on: it is part of the UKI the firmware verified. The path is read as
/// long as the event's `LengthOfDevicePath` says, whatever follows it. An
/// event whose data are no image's load event is a component the firmware
/// verifies.
fn verified_at_all(event: &Event) -> bool {
    let Some(path) = event
        .data
        .get(IMAGE_LOAD_EVENT - 8..IMAGE_LOAD_EVENT)
        .and_then(|length| usize::try_from(u64::from_le_bytes(length.try_into().ok()?)).ok())
        .and_then(|length| {
            event
                .data
                .get(IMAGE_LOAD_EVENT..IMAGE_LOAD_EVENT.checked_add(length)?)
        })
        .and_then(|path| load_option::device_path(path).ok())
    else {
        return true;
    };
    // A volume -- in flash, or in memory -- then the file in it.
    let firmware_volume = path.split_last().is_some_and(|(file, volume)| {
        file.is(MEDIA, FIRMWARE_FILE)
            && !volume.is_empty()
            && volume
                .iter()
                .all(|node| node.is(MEDIA, FIRMWARE_VOLUME) || node.is(HARDWARE, MEMORY_MAPPED))
    });
    let stub_payload = matches!(
        &path[..],
        [Node::Other { kind: MEDIA, subtype: VENDOR, data }] if data[..] == STUB_PAYLOAD.bytes()
    );
    !(firmware_volume || stub_payload)
}

impl Log {
    /// The events of PCR 7, each with its index.
    fn secure_boot_events(&self) -> impl Iterator<Item = (usize, &Event)> {
        self.events
            .iter()
            .enumerate()
            .filter(|(_, event)| event.pcr == u32::from(SECURE_BOOT_PCR))
    }

    /// The events of PCR 7 of `kind`, each with its index.
    fn secure_boot_events_of(&self, kind: Kind) -> impl Iterator<Item = (usize, &Event)> {
        self.secure_boot_events()
            .filter(move |(_, event)| event.kind == kind)
    }

    /// The measurements of PK, KEK, db and dbx in PCR 7, by
    /// [`Database::ALL`]'s order, each where the log holds one.
    fn policy(&self) -> Result<[Option<Measured>; 4], Error> {
        let mut measured: [Option<Measured>; 4] = [None, None, None, None];
        for (index, event) in self.secure_boot_events_of(Kind::VariableDriverConfiguration) {
            let variable =
                variable::read(&event.data).map_err(|_| Error::Unrecomputable { event: index })?;
            let Some(database) = Database::ALL
                .into_iter()
                .find(|database| variable.is(database.vendor(), database.word()))
            else {
                continue;
            };
            let slot = &mut measured[index_of(database)];
            if slot.is_some() {
                return Err(Error::Remeasured {
                    database,
                    event: index,
                });
            }
            *slot = Some(Measured {
                event: index,
                variable,
            });
        }
        Ok(measured)
    }

    /// Whether the firmware verified what it started: the one measurement
    /// of `SecureBoot` in PCR 7 says 1 -- an authority measured is no
    /// proof, as an action's text relabelled an authority holds its
    /// digest. 0, or no bytes where the variable is missing, says it did
    /// not, where no authority was measured.
    ///
    /// # Errors
    ///
    /// [`Error::SecureBootUnmeasured`] where the log measures no
    /// `SecureBoot`, [`Error::SecureBootUnproven`] where it measures two,
    /// another value, or an authority where it was 0: not proven, never
    /// taken as on.
    fn secure_boot(&self) -> Result<State, Error> {
        let mut said = None;
        for (index, event) in self.secure_boot_events_of(Kind::VariableDriverConfiguration) {
            let held =
                variable::read(&event.data).map_err(|_| Error::Unrecomputable { event: index })?;
            if !held.is(GLOBAL_VARIABLE, SECURE_BOOT) {
                continue;
            }
            if said.is_some() {
                return Err(Error::SecureBootUnproven { event: index });
            }
            let on = match held.data[..] {
                [1] => true,
                [] | [0] => false,
                _ => return Err(Error::SecureBootUnproven { event: index }),
            };
            said = Some(State {
                event: index,
                variable: held,
                on,
            });
        }
        let state = said.ok_or(Error::SecureBootUnmeasured)?;
        if !state.on
            && let Some((event, _)) = self.secure_boot_events_of(Kind::VariableAuthority).next()
        {
            return Err(Error::SecureBootUnproven { event });
        }
        Ok(state)
    }

    /// That `changes` of db or dbx keep every authority the log measured,
    /// and, where the firmware verified what it started (`secure_boot`),
    /// revoke nothing it verified and let it start nothing more than
    /// `components` vouches for (the module's documentation).
    fn authorities_kept(
        &self,
        measured: &[Option<Measured>; 4],
        changes: &[Change],
        components: Components,
        loaded: &[Loaded],
        secure_boot: bool,
    ) -> Result<(), Error> {
        let lists = |database: Database, measured_only: bool| {
            let held = measured[index_of(database)]
                .as_ref()
                .map_or(&[][..], |held| &held.variable.data[..]);
            let (bytes, measured) = match changed(changes, database) {
                Some(content) if !measured_only => (content, false),
                _ => (held, true),
            };
            signature_list::read(bytes)
                .map(|lists| entries(&lists))
                .map_err(|_| Error::Unreadable { database, measured })
        };
        let databases = Databases {
            old: lists(Database::Allowed, true)?,
            new: lists(Database::Allowed, false)?,
            was_forbidden: lists(Database::Forbidden, true)?,
            forbidden: lists(Database::Forbidden, false)?,
        };
        let authorities = self.authorities_held(&databases)?;
        if secure_boot {
            Self::nothing_more(&databases, authorities, components, loaded)?;
        }
        Ok(())
    }

    /// That `databases` keep every authority of db the log measured: each
    /// in db, nothing new tried before it, none revoked. How many there
    /// are.
    fn authorities_held(&self, databases: &Databases) -> Result<usize, Error> {
        let Databases { old, new, .. } = databases;
        let forbidden = revoked(&databases.forbidden);
        let same_certificates = certificates(old).eq(certificates(new));
        let mut first_old: BTreeMap<&[u8], usize> = BTreeMap::new();
        for (at, held) in old.iter().enumerate() {
            first_old.entry(&held.1[..]).or_insert(at);
        }
        let mut first_new: BTreeMap<([u8; 16], &[u8]), usize> = BTreeMap::new();
        for (at, held) in new.iter().enumerate() {
            first_new.entry((held.0.bytes(), &held.1[..])).or_insert(at);
        }
        let certificates_before = certificates_before(old, new);
        // edk2's IsSignatureFoundInDatabase stops at the first entry of a
        // list type whose data, after its owner, are the digest sought.
        let mut first_digest: BTreeMap<([u8; 16], &[u8]), usize> = BTreeMap::new();
        for (at, held) in new.iter().enumerate() {
            first_digest
                .entry((held.0.bytes(), &held.1[OWNER.min(held.1.len())..]))
                .or_insert(at);
        }
        let mut authorities = BTreeSet::new();
        for (index, event) in self.secure_boot_events_of(Kind::VariableAuthority) {
            let authority =
                variable::read(&event.data).map_err(|_| Error::Unrecomputable { event: index })?;
            if !authority.is(IMAGE_SECURITY_DATABASE, Database::Allowed.word()) {
                return Err(Error::Foreign { event: index });
            }
            if !authorities.insert(authority.data.clone()) {
                return Err(Error::AuthorityRepeated { event: index });
            }
            let was = *first_old
                .get(&authority.data[..])
                .ok_or(Error::AuthorityUnknown { event: index })?;
            let kind = old[was].0;
            let is = *first_new
                .get(&(kind.bytes(), &authority.data[..]))
                .ok_or(Error::AuthorityLeaves { event: index })?;
            let preceded = if kind == X509 {
                certificates_before[is].is_some_and(|furthest| furthest >= was)
            } else {
                !same_certificates
                    || first_digest.get(&(
                        kind.bytes(),
                        &authority.data[OWNER.min(authority.data.len())..],
                    )) != Some(&is)
            };
            if preceded {
                return Err(Error::AuthorityPreceded { event: index });
            }
            if forbidden.contains(&(
                kind.bytes(),
                &authority.data[OWNER.min(authority.data.len())..],
            )) {
                return Err(Error::Revoked { event: index });
            }
        }
        Ok(authorities.len())
    }

    /// That `databases`, where the firmware verified what it started,
    /// revoke none of it, change nothing whose effect the log does not
    /// show, and let it start nothing more than `components` vouches for.
    fn nothing_more(
        databases: &Databases,
        authorities: usize,
        components: Components,
        loaded: &[Loaded],
    ) -> Result<(), Error> {
        let Databases {
            old,
            new,
            was_forbidden,
            forbidden,
        } = databases;
        let revoking = revoked(forbidden);
        for component in loaded {
            if revoking.contains(&(SHA256.bytes(), &component.authenticode[..])) {
                return Err(Error::Revoked {
                    event: component.event,
                });
            }
        }
        if let Some(first) = loaded.first()
            && authorities == 0
        {
            return Err(Error::Unauthorized { event: first.event });
        }
        if added(forbidden, was_forbidden)
            .into_iter()
            .chain(added(was_forbidden, forbidden))
            .any(|(kind, _)| *kind != SHA256)
        {
            return Err(Error::Unjudged {
                database: Database::Forbidden,
            });
        }
        let gained = added(new, old);
        if gained
            .iter()
            .any(|(kind, _)| *kind != SHA256 && *kind != X509)
        {
            return Err(Error::Unjudged {
                database: Database::Allowed,
            });
        }
        let digests: BTreeSet<([u8; 16], &[u8])> = revoked(old);
        let mut loaded_digests: BTreeMap<&[u8], usize> = BTreeMap::new();
        for component in loaded {
            loaded_digests
                .entry(&component.authenticode[..])
                .or_insert(component.event);
        }
        for (kind, entry) in &gained {
            let digest = &entry[OWNER.min(entry.len())..];
            if *kind == SHA256
                && !digests.contains(&(SHA256.bytes(), digest))
                && let Some(event) = loaded_digests.get(digest)
            {
                return Err(Error::AuthorityAdded { event: *event });
            }
        }
        if components == Components::Unknown {
            for (database, widened) in [
                (Database::Allowed, !gained.is_empty()),
                (
                    Database::Forbidden,
                    !added(was_forbidden, forbidden).is_empty(),
                ),
            ] {
                if widened {
                    return Err(Error::Widened { database });
                }
            }
        }
        Ok(())
    }
}
