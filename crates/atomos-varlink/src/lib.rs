// SPDX-License-Identifier: Apache-2.0

//! Varlink, synchronous (decision 0136): the interprocess protocol of
//! systemd and of the atomos Network Manager's processes -- JSON objects
//! over a Unix stream socket, each ended by a NUL byte, descriptors beside
//! a message -- as atomos speaks it, inspectable with `varlinkctl`.
//!
//! - [`message`]: one message, a call or a reply, read ([`message::read`],
//!   held to what the protocol defines) and written.
//! - [`connection`]: a connection that does not wait: messages cut from
//!   the bytes that came, each with its descriptors, and messages sent as
//!   far as the socket takes them; bounded in what it holds.
//! - [`client`]: a client whose every wait is bounded by its deadline.
//! - [`service`]: the service interface every service answers,
//!   `org.varlink.service`, and an [`service::Interface`] a service
//!   serves: its name, atomos's own or a standard's (`atomos-namespace`,
//!   decision 0319), and its description, which declares it.
//!
//! A service's own loop -- which connections it waits on, what it answers
//! -- is the service's: a crate that serves an interface builds it from
//! these, as the Network Manager does in one thread around `poll(2)`.
//!
//! The `varlink` crate is blocking but passes no descriptors; `zlink` passes
//! them but is asynchronous (CONTRIBUTING §14): so this is atomos's own.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod client;
pub mod connection;
pub mod message;
pub mod service;
