// SPDX-License-Identifier: Apache-2.0

//! eSCL, the protocol network scanners speak for Apple's devices and for
//! Mopria's, as a client speaks it (decision 0224): HTTP/1.1 with XML
//! documents in two namespaces, the scanner's (`scan`) and the Printer
//! Working Group's (`pwg`), whose prefixes each device chooses for itself.
//!
//! - [`capabilities`]: what a scanner says it can do -- its sources, their
//!   sizes, colour modes, formats and resolutions.
//! - [`status`]: what it says it is doing -- its state, its feeder's, its
//!   jobs.
//! - [`settings`]: the job a client asks for, written as the scanner reads
//!   it.
//! - [`choice`]: the settings an app's request comes to on a scanner,
//!   lossless where the scanner offers it (SC-11).
//! - [`condition`]: what stops a job now, each with what to do (SC-21).
//! - [`quirks`]: what single devices need beyond the protocol, as data
//!   (SC-23).
//! - [`location`]: a job's address from the scanner's `Location`.
//! - [`client`]: a scanner asked over the one HTTPS client: its documents,
//!   a job started, its pages streamed, retried as devices need (SC-22),
//!   and cancelled.
//!
//! Written from devices' observed behaviour and from what sane-airscan and
//! ipp-usb document of it, never from the Mopria specification, whose
//! licence permits no derivative. Every document a scanner sends is
//! untrusted: it is read by atomos's one XML reader, `atomos-xml`, under
//! the crate's bounds -- a megabyte at most, 32 levels, 10,000 elements,
//! 4 KiB of text in one, 64 attributes, 32 namespace declarations in
//! scope, no document type and no entity but XML's own -- and each
//! reader of one has a fuzz target (`fuzz/targets/read_escl_*.rs`, SC-6).

#![forbid(unsafe_code)]

pub mod capabilities;
pub mod choice;
pub mod client;
pub mod condition;
pub mod location;
pub mod quirks;
pub mod settings;
pub mod status;
mod xml;

atomos_error::error! {
    /// Why a scanner's document, or a job's address, could not be read: one
    /// type for every reader of the crate, since they share the one XML reader
    /// and its bounds. Whose document it was -- a scanner's answer -- is its
    /// caller's to say, once.
    #[derive(Debug)]
    pub enum Malformed {
        /// A document the one XML reader refuses: beyond its bounds, or no
        /// well-formed XML. Said as the reader says it, the place and then
        /// the reason, with no frame of its own.
        #[error(transparent)]
        Document(#[from] atomos_xml::Error),
        /// The root element is not the document's kind.
        #[error("the document is no {expected}")]
        Unexpected {
            /// The element the root was to be.
            expected: &'static str,
        },
        /// An element the document must hold and does not.
        #[error("no {element}, which the document must hold")]
        Missing {
            /// The element missing, with its namespace's usual prefix.
            element: &'static str,
        },
        /// An element whose text is no value of its kind.
        #[error("a {element} that is no value of its kind")]
        Invalid {
            /// The element, with its namespace's usual prefix.
            element: &'static str,
        },
        /// A `Location` that is no path beginning with '/' in printable ASCII,
        /// or empty.
        #[error("a Location that is no path beginning with '/' in printable ASCII")]
        Location,
        /// A base address that is no `http` or `https` address.
        #[error("a base address that is no http or https address")]
        Base,
    }
}
