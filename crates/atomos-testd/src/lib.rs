// SPDX-License-Identifier: Apache-2.0

//! What a fuzz target must link of the test daemon (CONTRIBUTING §5d rule
//! 4): the head of an HTTP answer as the TLS checker reads it, from a
//! server under test that may send anything ([`head`]), a TCP segment as
//! the prober reads it off a network's wire, from anybody ([`segment`]),
//! and a DNS message on a stream as the world's resolvers read it, from
//! any client ([`framed`]).
//! The rest is the program's, `src/main.rs`, and no crate can link it --
//! the checker's handshake, which offers what the policy refuses, among it
//! (decision 0074).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod framed;
pub mod head;
pub mod segment;
