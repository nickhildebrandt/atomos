// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Why a document could not be opened at all.
//!
//! Everything short of this is read past and said as a
//! [`Diagnostic`](crate::diagnostic::Diagnostic).

use atomos_budget::Stop;

/// The security handler a document's `/Encrypt` dictionary names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityHandler {
    /// `/Standard`: the password-based handler of ISO 32000-2 section 7.6.4.
    Standard,
    /// `/Adobe.PubSec` and the other public-key handlers of section 7.6.5.
    PublicKey,
    /// A handler the specification does not define.
    Other,
}

impl std::fmt::Display for SecurityHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Standard => "the standard security handler",
            Self::PublicKey => "a public-key security handler",
            Self::Other => "a security handler the specification does not define",
        })
    }
}

atomos_error::error! {
    /// Why a document could not be opened.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// Neither the cross-reference data nor a scan of the file found a
        /// document catalogue.
        #[error("the file holds no document catalogue, not even after a scan of its objects")]
        NoCatalogue,
        /// The document is encrypted; its handler is not built yet.
        #[error(
            "the document is encrypted with {0}, and atomos reads no encrypted document yet: its security handlers are not built"
        )]
        Encrypted(SecurityHandler),
        /// The budget or the request stopped the work before the document's
        /// structure was read.
        #[error("the document's structure was not read")]
        Stopped(#[from] Stop),
    }
}
