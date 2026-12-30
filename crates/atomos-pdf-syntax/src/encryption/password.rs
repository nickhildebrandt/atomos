// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A password in the forms a security handler's revision reads it, and
//! the one form atomos writes.

use atomos_cryptography::pdf::{PADDING, PASSWORD_MOST, Revision};
use atomos_password_policy::preparation::{Refusal, Use, prepared};
use atomos_secret::{Buffer, Bytes};

use crate::object::pdf_doc_encoded;

/// The forms of `password` that are tried, in order: the one `revision`
/// defines first -- `PDFDocEncoding` for revisions 2 to 4 (section
/// 7.6.4.3.2), SASLprep's UTF-8 for 5 to 7 (Algorithm 2.A, RFC 4013) --
/// and the password's UTF-8 as typed after it, where that differs: the
/// form a writer that skipped the step took. A password the defined form
/// cannot hold (a character `PDFDocEncoding` has no code for, one SASLprep
/// prohibits, more than its
/// [`INPUT_MOST`](atomos_password_policy::preparation::INPUT_MOST) bytes) is
/// tried as typed alone.
///
/// Each form is made of no more of the password than its revision reads,
/// so that a password of any length lays no more secret memory than that:
/// 32 bytes for revisions 2 to 4 (Algorithm 2, step a) -- `PDFDocEncoding`
/// of the first 32 characters, a byte each, and the first 32 bytes as
/// typed --, 127 for 5 to 7 (Algorithm 2.A, step a), as typed and after
/// SASLprep, whose input SASLprep bounds; the two are compared as the
/// derivation reads them.
pub(super) fn forms(password: &str, revision: Revision) -> Vec<Bytes> {
    let most = if revision.is_aes_256() {
        PASSWORD_MOST
    } else {
        PADDING.len()
    };
    let typed = atomos_secret::bytes(
        password
            .as_bytes()
            .get(..most)
            .unwrap_or(password.as_bytes()),
    );
    let defined = if revision.is_aes_256() {
        prepared(password, Use::Query).ok()
    } else {
        let read = password
            .char_indices()
            .nth(most)
            .and_then(|(end, _)| password.get(..end))
            .unwrap_or(password);
        pdf_doc_encoded(read)
    }
    .map(|form| {
        // Cut where it lies, the rest wiped: nothing copied.
        let mut cut = Buffer::from(form);
        cut.truncate(most);
        Bytes::from(cut)
    });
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
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::pdf::{PASSWORD_MOST, Revision};
    use atomos_password_policy::preparation::INPUT_MOST;

    use super::forms;

    /// Each form's bytes, as they are.
    fn bytes(password: &str, revision: Revision) -> Vec<Vec<u8>> {
        forms(password, revision)
            .iter()
            .map(|form| form.expose_secret().to_vec())
            .collect()
    }

    /// Verifies: REQ-PDF-219. Technique: boundary value analysis (a
    /// password of the length a revision reads, one longer, and one past
    /// SASLprep's bound). Oracle: ISO 32000-2 Algorithm 2, step a (32
    /// bytes) and Algorithm 2.A, step a (127 bytes): the part of a password
    /// past them changes no key, so the forms made of the part alone are
    /// the forms of the whole.
    #[test]
    fn each_form_holds_no_more_of_the_password_than_its_revision_reads() {
        let long = "p".repeat(40);
        assert_eq!(bytes(&long, Revision::R4), vec![vec![b'p'; 32]]);
        assert_eq!(bytes(&long, Revision::R4), bytes(&long[..32], Revision::R4));
        // A character past the 32nd that `PDFDocEncoding` has no code for
        // changes nothing either.
        let past = format!("{}\u{4e00}", "p".repeat(32));
        assert_eq!(bytes(&past, Revision::R4), vec![vec![b'p'; 32]]);
        // Revision 6: SASLprep's form and the typed one, each cut to 127
        // bytes, the same, so one form.
        let longer = "p".repeat(200);
        assert_eq!(
            bytes(&longer, Revision::R6),
            vec![vec![b'p'; PASSWORD_MOST]]
        );
        // Past SASLprep's bound, the typed form alone, cut.
        let longest = "p".repeat(INPUT_MOST + 1);
        assert_eq!(
            bytes(&longest, Revision::R6),
            vec![vec![b'p'; PASSWORD_MOST]]
        );
    }
}
