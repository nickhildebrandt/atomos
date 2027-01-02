// SPDX-License-Identifier: Apache-2.0

//! What a machine's TPM attests, worked out without a TPM.
//!
//! - [`event_log`]: the firmware's event log -- the TCG PC Client Platform
//!   Firmware Profile's crypto-agile log, as Linux hands it on at
//!   [`event_log::KERNEL_LOG`] -- read, written again, replayed into the
//!   PCRs it yields and held to the values a TPM reads
//!   ([`event_log::replay`]), its events of PCR 7 believed only where
//!   their digests bind what they say, and PCR 7 predicted after a change
//!   of PK, KEK, db or dbx, or after Secure Boot is switched on
//!   ([`event_log::prediction`]).
//! - The TPM's own structures, by the one reader atomos has of each (the
//!   coordinator's ruling coretech-r3): an object's public area and its
//!   Name ([`public`]), an attestation -- a quote, a certification, a
//!   session's audit -- and its signature ([`attest`]), read strictly and
//!   written back as read.
//! - The endorsement key's templates and certificate as the TCG's EK
//!   Credential Profile defines them ([`endorsement`]), and a credential a
//!   verifier challenges a TPM with, made for an endorsement key and an
//!   attestation key's Name ([`credential`]).
//!
//! The one computation of PCR 7 atomos has (the coordinator's intake of
//! archreview-r22, R22-3; archreview-r28, R28-3) is for a machine that
//! seals a secret to PCR 7 before an update changes its Secure Boot
//! databases, a guest whose firmware is pinned, a verifier that judges a
//! quote, and the enrolment that reads which option ROMs a machine's
//! firmware starts, none keeping a reader of its own. None of them asks it
//! yet: its callers are tests -- the QEMU claim of PCR 7 in `atomos-testkit`
//! asks its prediction, and the hardware harness's claim `boot-authority`
//! holds a log to the TPM's PCR 7 by it, and `atomos_tpm::device`'s
//! `firmware_debug_mode`, which the test stand-in for atomos Setup asks
//! before it seals --, and its first caller in the product is the seal made anew before a change atomos makes to db, dbx,
//! KEK or PK (06-keychangereseal).
//!
//! The crate opens no device and reads no file: a caller reads the log and
//! the PCRs from the machine and hands them over as bytes and values, so
//! that the same function answers on the machine, in a build and in a
//! test.

#![forbid(unsafe_code)]

pub mod attest;
pub mod credential;
pub mod endorsement;
pub mod event_log;
mod marshal;
pub mod public;

pub use marshal::Malformed;
