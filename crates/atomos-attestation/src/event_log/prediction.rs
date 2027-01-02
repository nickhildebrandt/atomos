// SPDX-License-Identifier: Apache-2.0

//! PCR 7 predicted: the value it will hold at the next start after a change
//! of PK, KEK, db or dbx, worked out from this start's log; the drivers and
//! applications the log shows a firmware verified; the events of PCR 7
//! believed for what their types say, the one gate every reader of PCR 7's
//! policy passes ([`Verified::believed`]); and PCR 7's extra events, the
//! one reader of what a firmware measured there beyond the policy
//! ([`Verified::extra_events`]).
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
//! `UEFI Debug Mode` ([`Verified::debug_mode`]); where a protection is
//! switched off in its setup, an action of the firmware's own words, as
//! `DMA Protection Disabled` of Microsoft's Kernel DMA Protection
//! requirements for OEMs, which Dell's firmware ends in a nought; where it
//! could not measure at all, the separator's error form, its digest that
//! of the value 1 in place of the policy's (PFP section 3.3.2.2).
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
//! ## PCR 7's extra events
//!
//! An extra event of PCR 7 is every event a firmware extended into it
//! beyond Secure Boot's policy: not a variable of the policy, an authority
//! of an entry of db as the log measured it, an SPDM device's policy or
//! authority of `devdb`, or a separator of 0 or all ones -- each judged by
//! what its data are, so that an event relabelled one of them is still
//! extra -- and never an `EV_NO_ACTION`, which extends nothing. Such an
//! event says a setting of the firmware's, as debug mode or a protection
//! switched off, and it changes PCR 7 as surely as the policy does. Each is
//! known by its type and its digest of the SHA-256 bank ([`Identity`]); an
//! action carries its text as bytes, the noughts that end it removed, which
//! a caller escapes before it shows them. [`Verified::extra_events`] reads
//! them, from a log held to the TPM's PCR 7 alone. This crate judges none
//! of them: its callers hold them to the machine's enrolment record, as
//! they hold PK, KEK and db to it (the coordinator's ruling attack-r21 D2,
//! 2026-12-30; attack-r50 D1, asked of the coordinator), by the one
//! comparison [`unrecorded`] -- a log passes where its extra events lie
//! within the record's, and one the record holds and the log lacks, a
//! protection switched on again, refuses nothing.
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
//! Refused as well, as the log cannot answer them:
//!
//! - A change of PK between none and some: the firmware enters or leaves
//!   setup mode, and `SecureBoot` and every authority change with it.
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
use atomos_image::pcr::{SECURE_BOOT_PCR, extend};
use atomos_image::signature_list::{
    self, GLOBAL_VARIABLE, IMAGE_SECURITY_DATABASE, List, SHA256, X509,
};

use super::replay::{Extension, Verified};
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

/// Whether `event` is a separator of 0 or all ones, or an action of text:
/// of the types a firmware measures into PCRs 2, 4 and 7, those whose
/// digest, which [`Log::verify`] held to their data, binds what they are. A
/// separator's data are four bytes of one value (PFP section 3.3.2), an
/// action's an ASCII string (PFP table 27) -- printable, and where a
/// firmware ends it in noughts, as Dell's `DMA Protection Disabled` ends in
/// one, printable before them; an image's Authenticode digest is of bytes
/// that are no text, and a variable's `UEFI_VARIABLE_DATA` is no text
/// either: it is printable up to noughts that end it only where its name is
/// empty or noughts alone and it holds no data, which no variable of the
/// policy and no authority does. So neither can stand behind them. Noughts
/// alone are no text. Every other type's digest is of what the data
/// describe -- an image, a blob --, so nothing but the log's word says what
/// it is; and the error separator's, of the value 1, says the firmware
/// measured nothing, which no event of PCRs 2, 4 and 7 is taken to be.
fn inert(event: &Event) -> bool {
    match event.kind {
        Kind::Separator => !event.is_measurement_error(),
        Kind::EfiAction => {
            let text = without_noughts(&event.data);
            (text.len() == event.data.len() || !text.is_empty())
                && text.iter().all(|byte| (0x20..=0x7e).contains(byte))
        }
        _ => false,
    }
}

/// `data` without the noughts that end it: an action's text, where a
/// firmware ended it as a C string.
fn without_noughts(data: &[u8]) -> &[u8] {
    let mut text = data;
    while let [before @ .., 0] = text {
        text = before;
    }
    text
}

/// The variables of Secure Boot's policy a firmware measures into PCR 7 as
/// `EV_EFI_VARIABLE_DRIVER_CONFIG` events (PFP section 3.3.4.8), each its
/// vendor and its name, in the PFP's order: `SecureBoot`, PK, KEK, db and
/// dbx, then dbt and dbr where they are present, then `AuditMode` and
/// `DeployedMode` where the platform is not deployed (UEFI 2.11, sections
/// 3.3 and 32.6.1).
const POLICY: [(Guid, &str); 9] = [
    (GLOBAL_VARIABLE, "SecureBoot"),
    (GLOBAL_VARIABLE, "PK"),
    (GLOBAL_VARIABLE, "KEK"),
    (IMAGE_SECURITY_DATABASE, "db"),
    (IMAGE_SECURITY_DATABASE, "dbx"),
    (IMAGE_SECURITY_DATABASE, "dbt"),
    (IMAGE_SECURITY_DATABASE, "dbr"),
    (GLOBAL_VARIABLE, "AuditMode"),
    (GLOBAL_VARIABLE, "DeployedMode"),
];

/// Whether `event`'s data are a variable of `devdb`: what an SPDM
/// device's policy and authority measure (PFP section 3.3.4.8, items 4
/// and 5).
fn of_device_database(event: &Event) -> bool {
    variable::read(&event.data).is_ok_and(|held| held.is(DEVICE_SECURITY_DATABASE, DEVICE_DATABASE))
}

/// Whether `event`, of PCR 7, is of Secure Boot's policy as the PFP lays
/// it out (section 3.3.4.8), each by what its data are, not by its type
/// alone: a variable of [`POLICY`]; an authority whose data are a variable
/// of db whose entry is one of `allowed`, db as the log measured it, in
/// either form of its digest -- of its data, or in PFP 1.05's form of the
/// entry alone --; an SPDM device's policy or authority of `devdb`; a
/// separator of 0 or all ones. No digest covers the type, and an
/// authority's digest holds of its data as a variable's does: so another
/// event relabelled an authority -- an action, its text no variable or
/// wrapped as an entry; a variable of no policy's name, its data kept --
/// names no entry db holds, and stays an extra event. An authority of
/// another verifier than db's, shim's, is one too: atomos starts what db
/// verifies, and the record holds what else a machine measured.
fn of_the_policy(event: &Event, allowed: &BTreeSet<Vec<u8>>) -> bool {
    match event.kind {
        Kind::VariableDriverConfiguration => variable::read(&event.data)
            .is_ok_and(|held| POLICY.iter().any(|(vendor, name)| held.is(*vendor, name))),
        Kind::VariableAuthority => variable::read(&event.data).is_ok_and(|entry| {
            entry.is(IMAGE_SECURITY_DATABASE, Database::Allowed.word())
                && allowed.contains(&entry.data)
        }),
        Kind::SpdmDevicePolicy | Kind::SpdmDeviceAuthority => of_device_database(event),
        Kind::Separator => !event.is_measurement_error(),
        _ => false,
    }
}

/// What an extra event of PCR 7 is known by (the module's documentation):
/// its type and its digest of the SHA-256 bank. Two events of one identity
/// measured the same thing the same way; a machine's enrolment record
/// holds the identities of the extra events it was enrolled with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identity {
    /// Its type, as the log says it.
    pub kind: Kind,
    /// Its digest of the SHA-256 bank, which the TPM's PCR 7 was held to.
    pub digest: [u8; 32],
}

impl Identity {
    /// The identity of the action `text` as a firmware measures it into
    /// PCR 7, every byte of it, a nought that ends it included: an
    /// `EV_EFI_ACTION` whose digest is of its data (PFP table 27).
    #[must_use]
    pub fn action(text: &[u8]) -> Self {
        Self {
            kind: Kind::EfiAction,
            digest: standard(Standard::TcgPcClientEvent, text),
        }
    }
}

/// An event a firmware extended into PCR 7 beyond Secure Boot's policy
/// (the module's documentation): such as a setting of the firmware's, a
/// protection switched off, or the separator's error form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraEvent<'a> {
    /// The event's index among the log's events.
    pub event: usize,
    /// What it is known by.
    pub identity: Identity,
    /// For an `EV_EFI_ACTION`, its text as the log holds it, without the
    /// noughts that end it: bytes the firmware wrote, never to be shown
    /// unescaped.
    pub text: Option<&'a [u8]>,
}

/// The events of `events` whose identity `record`, a machine's enrolment
/// record, does not hold, in the log's order: none where a log's extra
/// events lie within the record's. One the record holds and the log lacks
/// -- a protection switched on again -- is none of them. The one
/// comparison of a log's extra events with a machine's record.
#[must_use]
pub fn unrecorded<'a>(events: &[ExtraEvent<'a>], record: &[Identity]) -> Vec<ExtraEvent<'a>> {
    let record: BTreeSet<&Identity> = record.iter().collect();
    events
        .iter()
        .filter(|extra| !record.contains(&extra.identity))
        .copied()
        .collect()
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

atomos_error::error! {
    /// Why no value of PCR 7 after a change can be predicted from a log.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
        #[error("the change replaces {} twice", database.word())]
        Repeated {
            /// The variable.
            database: Database,
        },
        /// The log holds no measurement of a changed variable in PCR 7.
        #[error(
            "the log holds no measurement of {} in PCR 7, so where its new content is measured is not \
             known",
            database.word()
        )]
        Unmeasured {
            /// The variable.
            database: Database,
        },
        /// The log measures a variable twice in PCR 7: the firmware measured
        /// it again after it changed during the start (PFP section 3.3.4.8),
        /// and which measurement the next start keeps is not known.
        #[error("event {event} measures {} a second time in PCR 7", database.word())]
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
            database.word(),
            if *measured { "as the log measured it" } else { "as the change gives it" }
        )]
        Unreadable {
            /// The variable.
            database: Database,
            /// Whether its content in the log, rather than the change's.
            measured: bool,
        },
        /// The change sets a PK where there is none, or takes it away: the
        /// firmware leaves or enters setup mode, and Secure Boot's state and
        /// every authority change with it.
        #[error(
            "the change {} PK: the firmware changes its mode, and what PCR 7 then measures is no log's \
             of this start",
            if *set { "sets a" } else { "takes away the" }
        )]
        ModeChange {
            /// Whether it sets one, rather than takes it away.
            set: bool,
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
            database.word()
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
            database.word()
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

/// Every entry of `lists`, in the order the firmware tries them: each its
/// list's type, and its owner's bytes followed by its data, as an
/// authority's event measures the entry.
fn entries(lists: &[List]) -> Vec<(Guid, Vec<u8>)> {
    lists
        .iter()
        .flat_map(|list| {
            list.signatures.iter().map(|signature| {
                let mut entry = signature.owner.bytes().to_vec();
                entry.extend(&signature.data);
                (list.kind, entry)
            })
        })
        .collect()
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

impl<'a> Verified<'a> {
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
                Kind::SpdmDevicePolicy | Kind::SpdmDeviceAuthority => of_device_database(measured),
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
    /// (D-20261223-0423-2). The first of [`Self::extra_events`] whose
    /// digest is that of the PFP's text to its last byte
    /// ([`Identity::action`]), whatever type the log gives it: that digest
    /// is only ever of those bytes, and the action relabelled -- an
    /// authority of them, whose digest holds as well -- is still the
    /// firmware's debug mode.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 7 was not held to the TPM's value.
    pub fn debug_mode(&self) -> Result<Option<usize>, Error> {
        let debug_mode = Identity::action(DEBUG_MODE).digest;
        Ok(self
            .extra_events()?
            .into_iter()
            .find(|extra| extra.identity.digest == debug_mode)
            .map(|extra| extra.event))
    }

    /// PCR 7's extra events (the module's documentation): every event the
    /// firmware extended into PCR 7 that is not of Secure Boot's policy --
    /// no variable of it, authority of an entry of db as the log measured
    /// it, SPDM device's policy or authority of `devdb`, or separator of 0
    /// or all ones --, in the log's order, each with its identity and, for
    /// an action, its text. An `EV_NO_ACTION` extends nothing and is none.
    /// Whether an event of PCR 7 is believed for what its type says is
    /// [`Self::believed`]'s to judge: an event it refuses is an extra event
    /// here all the same.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 7 was not held to the TPM's value:
    /// the log's events of it are its word alone.
    pub fn extra_events(&self) -> Result<Vec<ExtraEvent<'a>>, Error> {
        self.held_all(&[SECURE_BOOT_PCR.into()])?;
        let log: &'a Log = self.log;
        let allowed = log.allowed();
        Ok(log
            .events
            .iter()
            .zip(self.extensions.iter().copied())
            .enumerate()
            .filter_map(|(index, (event, extension))| {
                let Extension { pcr, digest } = extension?;
                (pcr == usize::from(SECURE_BOOT_PCR) && !of_the_policy(event, &allowed)).then(
                    || ExtraEvent {
                        event: index,
                        identity: Identity {
                            kind: event.kind,
                            digest,
                        },
                        text: (event.kind == Kind::EfiAction).then(|| without_noughts(&event.data)),
                    },
                )
            })
            .collect())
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
    /// `changes` replace their variables' contents, where this start
    /// measured what the log says.
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] where PCR 2, 4 or 7 was not held to the TPM's
    /// value; [`Error`], naming the variable or the event, where the log, the
    /// change and what `components` vouches for leave the next start's
    /// PCR 7 unknown (the module's documentation says which).
    pub fn predicted(&self, changes: &[Change], components: Components) -> Result<[u8; 32], Error> {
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
        let secure_boot = log.secure_boot()?;
        for change in changes {
            let database = change.database;
            let held = measured[index_of(change.database)]
                .as_ref()
                .ok_or(Error::Unmeasured { database })?;
            signature_list::read(&change.content).map_err(|_| Error::Unreadable {
                database,
                measured: false,
            })?;
            if change.database == Database::PlatformKey
                && held.variable.data.is_empty() != change.content.is_empty()
            {
                return Err(Error::ModeChange {
                    set: held.variable.data.is_empty(),
                });
            }
        }
        if changed(changes, Database::Allowed).is_some()
            || changed(changes, Database::Forbidden).is_some()
        {
            log.authorities_kept(
                &measured,
                changes,
                components,
                &self.components(),
                secure_boot,
            )?;
        }
        let mut pcr = [0; 32];
        for (index, extension) in self.extensions.iter().copied().enumerate() {
            let Some(extension) =
                extension.filter(|extension| extension.pcr == usize::from(SECURE_BOOT_PCR))
            else {
                continue;
            };
            let remeasured = Database::ALL.into_iter().find_map(|database| {
                let held = measured[index_of(database)]
                    .as_ref()
                    .filter(|held| held.event == index)?;
                let content = changed(changes, database)?;
                Some(standard(
                    Standard::TcgPcClientEvent,
                    &Variable {
                        data: content.to_vec(),
                        ..held.variable.clone()
                    }
                    .bytes(),
                ))
            });
            pcr = extend(&pcr, &remeasured.unwrap_or(extension.digest));
        }
        Ok(pcr)
    }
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

    /// Every entry of db as the log measured it in PCR 7, each its owner's
    /// bytes followed by its data, as an authority's event measures an
    /// entry: of every measurement of db that is a run of signature lists.
    fn allowed(&self) -> BTreeSet<Vec<u8>> {
        self.secure_boot_events_of(Kind::VariableDriverConfiguration)
            .filter_map(|(_, event)| variable::read(&event.data).ok())
            .filter(|held| held.is(IMAGE_SECURITY_DATABASE, Database::Allowed.word()))
            .filter_map(|held| signature_list::read(&held.data).ok())
            .flat_map(|lists| entries(&lists))
            .map(|(_, entry)| entry)
            .collect()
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
    fn secure_boot(&self) -> Result<bool, Error> {
        let mut said = None;
        for (index, event) in self.secure_boot_events_of(Kind::VariableDriverConfiguration) {
            let held =
                variable::read(&event.data).map_err(|_| Error::Unrecomputable { event: index })?;
            if !held.is(GLOBAL_VARIABLE, "SecureBoot") {
                continue;
            }
            if said.is_some() {
                return Err(Error::SecureBootUnproven { event: index });
            }
            said = Some(match held.data[..] {
                [1] => true,
                [] | [0] => false,
                _ => return Err(Error::SecureBootUnproven { event: index }),
            });
        }
        let on = said.ok_or(Error::SecureBootUnmeasured)?;
        if !on && let Some((event, _)) = self.secure_boot_events_of(Kind::VariableAuthority).next()
        {
            return Err(Error::SecureBootUnproven { event });
        }
        Ok(on)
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
