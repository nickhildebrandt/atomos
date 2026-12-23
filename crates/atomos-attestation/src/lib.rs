// SPDX-License-Identifier: Apache-2.0

//! What a machine's TPM attests, worked out without a TPM.
//!
//! - [`event_log`]: the firmware's event log -- the TCG PC Client Platform
//!   Firmware Profile's crypto-agile log, as Linux hands it on at
//!   `/sys/kernel/security/tpm0/binary_bios_measurements` -- read, written
//!   again, replayed into the PCRs it yields and held to the values a TPM
//!   reads ([`event_log::replay`]), and PCR 7 predicted after a change of
//!   PK, KEK, db or dbx ([`event_log::prediction`]).
//!
//! The one computation of PCR 7 atomos has (the coordinator's intake of
//! archreview-r22, R22-3; archreview-r28, R28-3): a machine that seals a
//! secret to PCR 7 before an update changes its Secure Boot databases, a
//! guest whose firmware is pinned, a verifier that judges a quote, and the
//! enrolment that reads which option ROMs a machine's firmware starts each
//! ask it here, and none keeps a reader of its own.
//!
//! The crate opens no device and reads no file: a caller reads the log and
//! the PCRs from the machine and hands them over as bytes and values, so
//! that the same function answers on the machine, in a build and in a
//! test.

#![forbid(unsafe_code)]

pub mod event_log;
