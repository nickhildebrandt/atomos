// SPDX-License-Identifier: Apache-2.0

//! Varlink (decision 0136): the interprocess protocol of
//! systemd and of the atomos Network Manager's processes -- JSON objects
//! over a Unix stream socket, each ended by a NUL byte, descriptors beside
//! a message -- as atomos speaks it, inspectable with `varlinkctl`.
//!
//! - [`message`]: one message, a call or a reply, read ([`message::read`],
//!   held to what the protocol defines) and written.
//! - [`framer`]: the stream cut into its messages at their NULs, with no
//!   socket of its own -- each message bounded, what is held ahead of its
//!   being taken bounded, and each message's place in the stream -- for
//!   every reader of a Varlink stream, on a socket of its own or on
//!   another's main loop; and, for a stream that carries secrets, read
//!   into secret memory a message at a time through the reader it is
//!   handed, each message lent where it lies and wiped as it goes.
//! - [`connection`]: a connection that does not wait: messages cut from
//!   the bytes that came by the framer, each with its descriptors, and
//!   messages sent as far as the socket takes them.
//! - [`client`]: a client whose every wait is bounded by its deadline,
//!   for a program that runs no loop.
//! - `dispatch` (the `event-loop` feature): a client on atomos's event
//!   loop, whose calls never wait and whose replies are handed to a
//!   callback the loop runs -- the same reading and sending as
//!   [`client`]'s, driven by the loop.
//! - `server` (the `serving` feature): the one form of a service on
//!   atomos-serving's loop -- its connections' calls read, the service
//!   interface answered from its description, every other call handed to
//!   the service's handler, its replies and errors sent in Varlink's form.
//! - [`service`]: the service interface every service answers,
//!   `org.varlink.service`, and an [`service::Interface`] a service
//!   serves: its name, atomos's own or a standard's (`atomos-namespace`,
//!   decision 0319), and its description, which declares it.
//!
//! A service serves on the one form, `server`; the services that still
//! wait in a loop of their own -- the Network Manager in one thread around
//! `poll(2)` among them -- move onto it one after the other. A crate whose
//! program runs no loop links neither feature, and none of the loop.
//!
//! The `varlink` crate is blocking but passes no descriptors; `zlink` passes
//! them but is asynchronous (CONTRIBUTING §14): so this is atomos's own.

#![forbid(unsafe_code)]

pub mod client;
pub mod connection;
#[cfg(feature = "event-loop")]
pub mod dispatch;
pub mod framer;
pub mod message;
#[cfg(feature = "serving")]
pub mod server;
pub mod service;
