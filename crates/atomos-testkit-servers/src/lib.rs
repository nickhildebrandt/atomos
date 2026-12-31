// SPDX-License-Identifier: Apache-2.0

//! The servers a test stands up on the loopback, in place of the world's,
//! built on the test kit's one way of running a program
//! (`atomos_testkit::run`) and on its proven ports
//! (`atomos_testkit_network::listening`).
//!
//! The one HTTP/1.1 server on the loopback of which every server here that
//! speaks HTTP is a configuration: [`http`] -- files [`hosted`] as a mirror
//! of Debian's archive or a publisher's server hosts them, and as each goes
//! wrong; a directory's files [`served`] to a machine on QEMU's network;
//! documents [`published`] over HTTPS, as a feed's publisher publishes
//! them; and the logs and metrics a machine's shippers send, [`received`]
//! -- but for the IPP printer's ([`ipp`]), which reads a request's body in
//! chunks, as no reader of [`http`]'s may until atomos-http reads chunks
//! (decision 0336).
//!
//! An IPP Everywhere printer a test stands up, scripted to fail as real
//! printers fail, over HTTP and over TLS: [`ipp`], with its one reader of
//! the printers' raster formats, [`printer_raster`] -- served by the one
//! server of a simulated device, `atomos-device-simulator`, which the eSCL
//! scanner (`atomos-escl-simulator`) is served by too; and the dyndns2
//! provider a program that keeps a domain asks: [`dyndns2`], served by the
//! same server.
//!
//! And the one shape of a test of a fetcher's body bound -- its length
//! read, a byte more refused: [`bound`].
//!
//! An answer a test's server gives, its status said in its head:
//!
//! ```
//! use atomos_testkit_servers::http::Answer;
//!
//! let answer = Answer::new(404).with_body(b"not here".to_vec());
//! assert_eq!(answer.status(), 404);
//! ```

#![forbid(unsafe_code)]

pub mod bound;
pub mod dyndns2;
pub mod hosted;
pub mod http;
pub mod ipp;
pub mod printer_raster;
pub mod published;
pub mod received;
pub mod served;
