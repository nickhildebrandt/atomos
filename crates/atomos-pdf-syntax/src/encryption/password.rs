// SPDX-License-Identifier: Apache-2.0

//! A password in the forms a security handler's revision reads it, and
//! the one form atomos writes.

use atomos_cryptography::pdf::Revision;
use atomos_password_policy::preparation::{Refusal, Use, prepared};
use atomos_secret::Bytes;

use crate::object::pdf_doc_encoded;

/// The forms of `password` that are tried, in order: the one `revision`
/// defines first -- `PDFDocEncoding` for revisions 2 to 4 (section
/// 7.6.4.3.2), SASLprep's UTF-8 for 5 to 7 (Algorithm 2.A, RFC 4013) --
/// and the password's UTF-8 as typed after it, where that differs: the
/// form a writer that skipped the step took. A password the defined form
/// cannot hold (a character `PDFDocEncoding` has no code for, one SASLprep
/// prohibits) is tried as typed alone.
pub(super) fn forms(password: &str, revision: Revision) -> Vec<Bytes> {
    let typed = atomos_secret::bytes(password.as_bytes());
    let defined = if revision.is_aes_256() {
        prepared(password, Use::Query)
            .ok()
            .map(|prepared| atomos_secret::bytes(prepared.expose_secret().as_bytes()))
    } else {
        pdf_doc_encoded(password)
    };
    match defined {
        Some(defined)
            if atomos_cryptography::secret::equal(
                defined.expose_secret(),
                typed.expose_secret(),
            ) =>
        {
            vec![defined]
        }
        Some(defined) => vec![defined, typed],
        None => vec![typed],
    }
}

/// `password` as revision 6 stores it: its UTF-8 after SASLprep's rules
/// for a password being set (RFC 4013, RFC 3454 section 7), so that every
/// reader that prepares the password it is given opens the document.
///
/// # Errors
///
/// [`Refusal`] for a password SASLprep refuses to store, naming the rule
/// and the place.
pub(super) fn stored(password: &str) -> Result<Bytes, Refusal> {
    prepared(password, Use::Stored)
        .map(|prepared| atomos_secret::bytes(prepared.expose_secret().as_bytes()))
}
