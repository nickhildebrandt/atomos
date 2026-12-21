// SPDX-License-Identifier: Apache-2.0

//! The atomos pooler for PostgreSQL (decision 0158): one per node, serving
//! every application on it through a socket in each pod, atomos's own
//! services among them, and the one way any of them reaches a database.
//!
//! This first slice is the pooler's core, without input or output:
//!
//! - [`engine`]: sessions lent a server connection a transaction at a time,
//!   pinned where they hold state that cannot move;
//! - [`carry`]: the settings and statements prepared by SQL that a session
//!   carries from one connection to the next, read back and made again;
//! - [`catalogue`]: which of a database's own functions leave state behind,
//!   and whether the database is opaque;
//! - [`fence`]: whether a commit in flight when its primary failed is
//!   committed, told apart from a reused transaction id by when it was
//!   stamped.
//!
//! The protocol, the lexer and the classifier are `atomos-pgwire`'s; the
//! node's sockets, identities and leases, which every protocol's proxy
//! shares, are `atomos-proxy`'s. The program -- its reactor, its sockets'
//! handover and its connections' TLS -- comes with roadmap M5.139 and
//! M5.140.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod carry;
pub mod catalogue;
pub mod engine;
pub mod fence;
