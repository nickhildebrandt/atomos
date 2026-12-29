// SPDX-License-Identifier: Apache-2.0

//! `atomos-device-signer`: the one program of an image that opens the TPM
//! for keys kept there (roadmap M4.69), so that no networked process opens
//! `/dev/tpmrm0` -- socket-activated, without network, as its own user in
//! the TPM's group, before `sysinit.target`, since the journal's anchor is
//! signed in decision 0065's moment.
//!
//! A connection is one request and one answer ([`atomos_signer::protocol`]):
//! the caller judged by the kernel's word -- its pidfd and the unit of the
//! system's manager whose group holds it (`atomos-peer`) -- against the
//! image's admissions ([`atomos_signer::admission`]); an operation of a
//! purpose done ([`operations`]); the answer written; who asked for what,
//! and what came of it, said to the journal. Typed operations only, never
//! "sign these bytes": the message the TPM signs the signer builds itself
//! ([`atomos_signer::message`]).
//!
//! It takes no word of its own; its command line's tree, by which `main`
//! reads its words before it takes its socket, is [`command_line`].

#![forbid(unsafe_code)]

pub mod command_line;
mod journal;
pub mod operations;
pub mod program;
pub mod serving;
