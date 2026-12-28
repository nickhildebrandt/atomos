// SPDX-License-Identifier: Apache-2.0

//! The driver's SHA-256, written as its readers write it: atomos's one
//! ([`atomos_cryptography::digest`], OpenSSL's), taken in the driver's own
//! process, in lower-case hexadecimal -- the form a list of sums, a record
//! of pinned sources, crates.io's index and `ci/secrets-allowed.tsv` keep a
//! digest in. The owner's ruling of 2026-12-27 (D-20261227-1526-10,
//! decision 0200's amendment of 2026-12-29): checksums by atomos's own
//! building block through OpenSSL, no foreign command started. Every
//! digest of the driver's is one of these two functions, or a release's
//! list's, which the release signer shares and which takes the same
//! SHA-256 in the same form (`atomos_release_record::sums::Digest`), so
//! that a reader of another's digest finds one form.

use std::fs::File;
use std::io;
use std::path::Path;

use atomos_cryptography::digest::{self, Hashing};

/// The SHA-256 of `bytes`, one value's own -- a text, a file's bytes held
/// whole -- in lower-case hexadecimal.
#[must_use]
pub fn of_bytes(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(digest::content(bytes))
}

/// The SHA-256 of the file at `path`, read through it a piece at a time
/// ([`Hashing::update_from`]), in lower-case hexadecimal.
///
/// # Errors
///
/// The file could not be opened or read.
pub fn of_file(path: &Path) -> Result<String, io::Error> {
    let mut hashing = Hashing::content();
    hashing.update_from(&mut File::open(path)?)?;
    Ok(atomos_hexadecimal::encode(hashing.finish()))
}

#[cfg(test)]
mod tests {
    use super::{of_bytes, of_file};

    /// FIPS 180-2's SHA-256 of "abc" (its example B.1; 180-4 prints none).
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    /// The SHA-256 of nothing.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /// Verifies: REQ-CI-26; REQ-CI-607.
    /// Technique: known answer, at the boundary of the input's length (none,
    /// three bytes), each form; and error guessing, a file that is not there.
    /// Oracle: FIPS 180-2's SHA-256 of "abc" (example B.1) and of the empty
    /// message, as `sha256sum` wrote them -- sixty-four lower-case digits.
    #[test]
    fn bytes_and_a_file_are_digested_as_fips_180_4_answers_and_a_missing_file_is_said() {
        assert_eq!(of_bytes(b"abc"), ABC);
        assert_eq!(of_bytes(b""), EMPTY);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let abc = directory.path().join("abc");
        std::fs::write(&abc, "abc").expect("written");
        assert_eq!(of_file(&abc).expect("digested"), ABC);
        let empty = directory.path().join("empty");
        std::fs::write(&empty, "").expect("written");
        assert_eq!(of_file(&empty).expect("digested"), EMPTY);
        let gone = of_file(&directory.path().join("gone")).expect_err("not there");
        assert_eq!(gone.kind(), std::io::ErrorKind::NotFound);
    }
}
