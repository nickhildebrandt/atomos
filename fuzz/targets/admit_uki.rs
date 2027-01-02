// SPDX-License-Identifier: Apache-2.0

//! A UKI admitted to be written (roadmap M8.51) as atomos Setup and the
//! updater admit one: its PE headers and its certificate table read, its
//! signature believed only where it is byte for byte the `SignedData` the
//! project's key makes of the image's hash, and its version read from its
//! signed `.osrel` -- admitted or refused, never a panic, a loop or an
//! allocation the file asked for.
//!
//! The first byte chooses how the rest is handed over. Even: as it came,
//! the outermost reader fed the raw bytes, as from a medium or the wire.
//! Odd: signed first with the project's key, where it is a PE image a
//! signature can be put in, and then one byte of it -- at the place the
//! next two bytes name, past the end none -- changed: so that what lies
//! behind the signature, the `.osrel` and the versions it says, is reached,
//! and a signed image changed after it was signed is refused. An image
//! admitted unchanged says the version its `.osrel` says, as a build writes
//! one; one changed is never admitted, unless the byte changed is one no
//! signature covers.
//!
//! Each image is held to a firmware's db and dbx as well, by the verdict a
//! prediction of PCR 7 derives an authority from (`signed_data::verdict`):
//! its signature, whatever its bytes, read without a panic, and the image
//! signed unchanged verified by the project's entry of db.
//!
//! The image comes from a medium atomos Setup starts from, and from an
//! administrator's push. Its seeds are a small UKI with an `.osrel` and a
//! `.cmdline` in each way, and the same cut short.
//!
//! Checksums: the Authenticode hash a signature vouches for, taken anew
//! over the image as the admission believes it; the reader behind it
//! called directly, `admitted`. The PE header's own checksum no signature
//! covers, and nothing here reads it.

use atomos_image::admission;
use atomos_image::gpt::Guid;
use atomos_image::signature_list::{List, Signature, X509};
use atomos_image::signed_data::{Presented, Signatory, Verdict, Vouching, verdict};
use atomos_testkit::secure_boot::PROJECT;

/// The project's certificate, believed.
static SIGNERS: std::sync::LazyLock<Vouching> = std::sync::LazyLock::new(|| {
    Vouching::new(std::slice::from_ref(&PROJECT.certificate))
        .unwrap_or_else(|error| panic!("the project's certificate: {error}"))
});

/// db holding the project's certificate alone, as a machine of the
/// project's holds it.
static ALLOWED: std::sync::LazyLock<Vec<List>> = std::sync::LazyLock::new(|| {
    let certificate = PROJECT
        .certificate
        .der()
        .unwrap_or_else(|error| panic!("the project's certificate: {error}"));
    vec![List {
        kind: X509,
        header: Vec::new(),
        size: 16 + certificate.len(),
        signatures: vec![Signature {
            owner: Guid::stored([0; 16]),
            data: certificate,
        }],
    }]
});

/// One run: the input as the first byte says.
fn exercise(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let _ = admission::admitted(rest, &SIGNERS);
        if let Ok(presented) = Presented::of(rest) {
            let _ = verdict(&presented, &ALLOWED, &ALLOWED);
        }
        return;
    }
    let Some((place, image)) = rest.split_first_chunk::<2>() else {
        return;
    };
    let signatory = Signatory::of(&PROJECT.certificate)
        .unwrap_or_else(|error| panic!("the project's certificate: {error}"));
    let Ok(mut signed) = signatory.signed(image.to_vec(), &PROJECT.key) else {
        return;
    };
    if let Ok(presented) = Presented::of(&signed) {
        assert_eq!(
            verdict(&presented, &ALLOWED, &[]),
            Ok(Verdict::Verified {
                kind: X509,
                entry: &ALLOWED[0].signatures[0],
            }),
            "an image the project's key signed, held to db holding its certificate"
        );
    }
    let unchanged = admission::admitted(&signed, &SIGNERS);
    if let Ok(admitted) = &unchanged {
        assert!(
            atomos_update_interface::is_version(&admitted.version),
            "a version not written as one: {}",
            admitted.version
        );
        assert_eq!(admitted.signer, signatory.fingerprint());
    }
    let at = usize::from(u16::from_le_bytes(*place));
    if let Some(byte) = signed.get_mut(at) {
        *byte ^= 0x01;
        let changed = admission::admitted(&signed, &SIGNERS);
        // Nothing changed after signing admits what was refused before.
        assert!(
            changed.is_err() || unchanged.is_ok(),
            "changed at {at}, admitted as {changed:?}, refused unchanged as {unchanged:?}"
        );
        if let (Ok(admitted), Ok(before)) = (&changed, &unchanged) {
            // A byte no signature covers -- the checksum, the table's
            // padding -- changes nothing a signature says.
            assert_eq!(admitted, before);
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
