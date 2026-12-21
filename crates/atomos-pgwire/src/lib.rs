// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL's frontend and backend protocol as the atomos pooler speaks
//! it (decision 0158), without any input or output: bytes in, messages out,
//! and the pooler's own messages written.
//!
//! - [`frame`]: a message's type byte and length, cut off a stream.
//! - [`body`]: a message's fields, and why a body that does not read is
//!   refused.
//! - [`startup`]: the packets a connection opens with -- the startup
//!   message, the requests for encryption and for cancelling, the protocol
//!   versions 3.0 and 3.2 and their cancel keys.
//! - [`frontend`]: what a client sends.
//! - [`backend`]: what a server sends, and what the pooler says itself.
//! - [`lexer`]: SQL cut into tokens as the server cuts it.
//! - [`classifier`]: what a statement leaves behind in a session.
//!
//! ## Why it is a crate of its own
//!
//! A proxy's parser is its attack surface: `PgBouncer` had 22 security flaws
//! in 2025 and 2026, most of them in framing and authentication parsing that
//! its own assessment says is not fuzzed. Every reader here is total --
//! every input is read or refused, never half-read -- forbids `unsafe`, and
//! has a fuzz target; and the classifier, which decides whether a session's
//! state can move, is held to PostgreSQL's own behaviour by the pooler's
//! tests against a real server.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod backend;
pub mod body;
pub mod classifier;
pub mod frame;
pub mod frontend;
pub mod lexer;
pub mod startup;
