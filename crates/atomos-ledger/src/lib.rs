// SPDX-License-Identifier: Apache-2.0

//! The one append-only log engine of atomos (decision 0307): every
//! evidence path -- the brake's decisions, the journal's checkpoints, the
//! project's acts, backups' provenance, the transparency log of signed
//! manifests -- is a log of this crate, and one verifier reads them all.
//! Their records are security evidence (decision 0160: the ledgers'
//! records, `DataKind::LedgerRecords` in atomos-config); a log is pruned
//! only where its writer asks ([`log::Log::prune`]), never by age here:
//! the velocity brake's keeper, the first, prunes its log at a checkpoint
//! to the evidence's period by authenticated time (`atomos-update brake
//! keep`, the coordinator's ruling of 2026-12-23).
//!
//! A log is a Merkle tree over opaque entries, stored as C2SP's
//! tlog-tiles has it (<https://c2sp.org/tlog-tiles>): the entries in
//! bundles and the tree in tiles of 256 hashes, each under a key written
//! once, and its head a checkpoint (<https://c2sp.org/tlog-checkpoint>) --
//! the size and root of the tree, signed as a C2SP signed note by RFC
//! 10073's composite -- that moves by compare and swap. Any leaf's
//! inclusion and any two heads' consistency are proven as RFC 9162 section
//! 2.1 defines it, and a log's count is anchored in the TPM by the
//! protocol the velocity brake's ledger was model-checked with.
//!
//! - [`hash`]: the tree's leaf and node hashes, and a tree grown in memory
//!   by a reader that takes a log's entries in order.
//! - [`proof`]: inclusion and consistency proofs, made and verified.
//! - [`tile`] and [`bundle`]: a tile's address and hashes, a bundle's
//!   entries.
//! - [`note`], [`checkpoint`] and [`key`]: the signed note, the checkpoint
//!   in it, and who signs and checks it.
//! - [`store`]: write-once keys and a head swapped by compare and swap,
//!   and the store in a local directory.
//! - [`log`]: a log, appended to, proven, pruned and verified whole.
//! - [`anchor`]: a log's counter in the TPM.
//!
//! A checkpoint is what a log signs over its tree. The TPM's
//! confidentiality primitive -- the vault's, the early key's, the host
//! key's -- is a seal (decision 0065), a word this crate never uses; and
//! "ledger" names this crate's logs alone.

#![forbid(unsafe_code)]

pub mod anchor;
pub mod bundle;
pub mod checkpoint;
pub mod decimal;
pub mod hash;
pub mod key;
pub mod log;
pub mod note;
pub mod proof;
pub mod store;
pub mod tile;
