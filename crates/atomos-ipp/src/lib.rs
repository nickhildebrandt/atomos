// SPDX-License-Identifier: Apache-2.0

//! IPP, the Internet Printing Protocol, as atomos speaks it (decision 0249):
//! one encoding of its messages for every party -- the client that asks a
//! printer, and the print service that answers its clients and asks the
//! printers in turn -- and the client half over the one HTTPS client.
//!
//! - [`message`]: a message read from bytes and written to them (RFC 8010
//!   section 3), every value held to its type, bounded against what a
//!   printer or a client may send.
//! - [`operation`] and [`status`]: the operations a client asks for and
//!   the status codes an answer carries (RFC 8011).
//! - [`printer`]: what a printer says of itself in its answer to
//!   Get-Printer-Attributes -- its state, what it accepts, its media, sides
//!   and colour modes.
//! - [`job`]: what a printer says of a job: its number, its state and why.
//! - [`ticket`]: the job a client asks for, held to what the printer says
//!   it supports -- refused, never substituted, where it does not.
//! - [`client`]: a printer asked over IPPS alone (RFC 7472) through an
//!   client of `atomos-https`: described, a job validated, printed with its
//!   document streamed, followed and cancelled.
//! - [`dnssd`]: the printers a DNS-SD browse found under `_ipps._tcp` and
//!   `_ipp._tcp`, read from their TXT records (PWG 5100.14, Apple's
//!   Bonjour Printing Specification), one device under both services one
//!   printer, reached at the address `atomos-mdns` admits (roadmap M12.75).
//!
//! Every reader of what a printer sends has a fuzz target
//! (`fuzz/targets/read_ipp_*.rs`).

#![forbid(unsafe_code)]

mod attributes;
pub mod client;
pub mod dnssd;
pub mod job;
pub mod message;
pub mod operation;
pub mod printer;
pub mod status;
pub mod ticket;

atomos_error::error! {
    /// Why a printer's answer could not be used: a message that could not be
    /// read, or one that does not say what its operation's answer must.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unusable {
        /// The message could not be read.
        #[error("the answer is no IPP message")]
        Malformed(#[from] message::Malformed),
        /// The printer refused the request: a status of neither success nor
        /// information.
        #[error("the printer answered {status}")]
        Refused {
            /// The status it answered.
            status: status::Status,
        },
        /// An attribute the answer must hold, and does not.
        #[error("the answer holds no {attribute}, which it must")]
        Missing {
            /// The attribute's name.
            attribute: &'static str,
        },
        /// An attribute whose value is not of the type or in the range its
        /// definition gives.
        #[error("the answer's {attribute} is no value of its kind")]
        Invalid {
            /// The attribute's name.
            attribute: &'static str,
        },
    }
}
