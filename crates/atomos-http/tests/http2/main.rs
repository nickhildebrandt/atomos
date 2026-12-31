// SPDX-License-Identifier: Apache-2.0

//! HTTP/2's machines (decision 0436) held to RFC 9113 and to h2 0.4.21's
//! own repository tests, rewritten from its asynchronous harness
//! (`tests/h2-support`, `tests/h2-tests`) onto the sans-IO connection: a
//! client and a server joined by bytes in memory, or one side fed frames
//! written by hand (`support`). Each ported test names the one it ports on
//! a line above it, `// Ports h2 0.4.21: tests/h2-tests/tests/<file>.rs
//! <test>`, or with the commit's hash for a test a commit after 0.4.21
//! added (`// Ports h2 0ef48bf: ...`); the crate's `ATTRIBUTION.md` lists
//! those that do not apply.
//!
//! - `exchanges`: requests and responses, their content and trailers,
//!   interim responses, `HEAD`, several streams at once (h2's
//!   `client_request.rs`, `server.rs`, `trailers.rs`,
//!   `informational_responses.rs`).
//! - `flow`: the windows of streams and of the connection, and content
//!   cut into frames (h2's `flow_control.rs`, `prioritization.rs`).
//! - `streams`: streams' states, resets and their errors, the streams at
//!   once (h2's `stream_states.rs`, `client_request.rs`, `server.rs`).
//! - `connection`: the preface, settings, PING, GOAWAY and the frames'
//!   reading (h2's `codec_read.rs`, `codec_write.rs`, `ping_pong.rs`,
//!   `go_away.rs`).
//! - `advisories`: every advisory and attack class of HTTP/2 since 2023,
//!   one test each with its breaker (the study httpcore, section 4).
//! - `bounds`: what a connection holds and writes, held to its caller's
//!   limits: its replies within the output's bound, a field block's
//!   buffers given back, a block nobody takes decoded whole.
//! - `answers`: a request the server does not take, handed to its caller
//!   to answer with its problem.
//! - `model`: a model of RFC 9113 section 5.1's states and section 6.9's
//!   windows against random frames, its invariants held after every step.

mod advisories;
mod answers;
mod bounds;
mod connection;
mod exchanges;
mod flow;
mod model;
mod streams;
mod support;
