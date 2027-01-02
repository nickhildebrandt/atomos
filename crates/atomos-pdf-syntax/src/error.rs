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
    /// Why an encrypted document stayed closed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Locked {
        /// The empty password does not open it: a person's is needed.
        #[error("a password opens it")]
        PasswordNeeded,
        /// The password given is neither the owner's nor a user's.
        #[error("the password given does not open it")]
        PasswordRefused,
        /// A password derived the key, but `/Perms` does not hold the
        /// dictionary's permissions: the dictionary was changed after it was
        /// encrypted (ISO 32000-2 Algorithm 13), and nothing is decrypted.
        #[error("its permissions were changed after it was encrypted, so it is not opened")]
        PermissionsForged,
        /// It is encrypted to recipients' certificates: a recipient's private
        /// key opens its seed, not a password.
        #[error("it is encrypted to its recipients' certificates, and a recipient's key opens it")]
        RecipientNeeded,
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
        /// The document is encrypted in a form atomos does not read: a
        /// handler, a revision or a crypt filter ISO 32000-2 and ISO/TS 32003
        /// do not define, a version, revision and crypt filters that do not
        /// go together, entries shorter than the revision writes them, or an
        /// `/Encrypt` that is neither a dictionary nor null.
        #[error("the document is encrypted with {0}, in a form atomos does not read")]
        Encrypted(SecurityHandler),
        /// The document is encrypted, and what was given does not open it.
        #[error("the document is encrypted, and {0}")]
        Locked(Locked),
        /// The budget or the request stopped the work before the document's
        /// structure was read.
        #[error("the document's structure was not read")]
        Stopped(#[from] Stop),
    }
}
