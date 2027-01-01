// SPDX-License-Identifier: Apache-2.0

//! Signing a UKI for Secure Boot (Q-137) and a kernel module for the
//! kernel ([decision 0054]), as a build asks for it: through its signer
//! ([`crate::signing`]), which holds the db key and the module key the build
//! never holds (roadmap M15.155).
//!
//! The firmware hashes the image as Authenticode defines and believes the
//! hash a signature vouches for when the signature's certificate is in its
//! db. The `SignedData` it reads -- and the one the kernel reads after a
//! module -- is written by [`atomos_image::signed_data`] through
//! `atomos_cryptography::cms`, as every CMS of atomos's is (decision 0368);
//! that module also believes a UKI as atomos signs it where a UKI is
//! admitted to be written (roadmap M8.51): always in atomos Setup and the
//! updater, and in `atomos install --image` only where the project's keys
//! directory holds the project's db certificate -- without it, `atomos
//! install` writes the finished build's UKI and boot loader unchecked and
//! says so in a note. The ranges of the image it covers are
//! [`atomos_image::authenticode`]'s.
//!
//! What is decided here:
//!
//! - **The signer signs nothing it did not build or hash itself** (the
//!   coordinator's ruling 1 on the enginesigning review). The build hands
//!   over what is to be signed, whole, in a file in memory sealed against
//!   every change: a UKI, whose Authenticode digest the signer works out
//!   and names in the signed attributes it builds and signs; a module,
//!   whose signature the kernel's format makes over the module's own
//!   SHA-256, which the signer holds to an unsigned ELF relocatable object
//!   and hashes. The build works out the same digest of a UKI itself, to
//!   hold the signature to the certificate before it lays it.
//! - **What the signer answers is held to its certificate** before it is
//!   laid: a signature the certificate's key did not make of what was asked
//!   ends the build, naming the request, and is never laid into an image.
//!
//! [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md

use atomos_signer::protocol::{Answer, Request};

use crate::signing::{Error, Signing};

/// What a kernel module starts with, as every ELF file does.
const ELF: &[u8] = b"\x7fELF";

/// What the kernel finds at a signed module's end.
const MAGIC: &[u8] = b"~Module signature appended~\n";

/// `PKEY_ID_PKCS7`, the kernel's `id_type` for a module's signature in
/// PKCS #7.
const PKCS7: u8 = 2;

impl Signing {
    /// `image`, a UKI, signed by the project's db key, as Authenticode has
    /// it: the image handed whole to be signed, and the `SignedData` the
    /// signature makes laid into its certificate table -- once the
    /// signature is shown to be the certificate's key's over the digest
    /// worked out here.
    ///
    /// # Errors
    ///
    /// What asking the signer said; [`Error::Signature`] for an image the
    /// signature cannot be put in, or a signature its certificate's key did
    /// not make of it.
    pub fn uki(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        let db = self.db()?;
        let request = Request::SignAuthenticode {
            length: u64::try_from(image.len()).unwrap_or(u64::MAX),
        };
        let signature = self.answered_handing(&request, &image, Answer::signed)?;
        let (unsigned, digest) = atomos_image::signed_data::authenticode_hash(image)?;
        Ok(db.signed_by(unsigned, &digest, &signature)?)
    }

    /// `module`, a kernel module, signed by the module key as the kernel's
    /// own `scripts/sign-file` signs one -- so that Debian's kernel, which
    /// checks a module its built-in keys do not know against the platform
    /// keyring, the UEFI db, loads it under `module.sig_enforce=1`.
    ///
    /// The format is the kernel's (`include/linux/module_signature.h`): the
    /// module, a PKCS #7 `SignedData`
    /// ([`atomos_image::signed_data::Signatory::detached_by`]), then the
    /// twelve bytes of `struct module_signature`, which name its length and
    /// say "PKCS #7", then the magic string. RSA PKCS #1 v1.5 is
    /// deterministic, so the same module and key give the same bytes as
    /// `sign-file`.
    ///
    /// A module is signed before it is compressed: the kernel checks the
    /// signature on what it decompressed.
    ///
    /// # Errors
    ///
    /// [`Error::NotAModule`] for what is no ELF file, asked of no signer
    /// (which refuses it too);
    /// [`Error::SignedAlready`] where the module carries a signature
    /// already; what asking the signer said; [`Error::Signature`] for a
    /// signature the module key did not make of the module.
    pub fn module(&self, module: &[u8]) -> Result<Vec<u8>, Error> {
        if !module.starts_with(ELF) {
            return Err(Error::NotAModule);
        }
        if module.ends_with(MAGIC) {
            return Err(Error::SignedAlready);
        }
        let certificate = self.module_signer()?;
        let request = Request::SignModule {
            length: u64::try_from(module.len()).unwrap_or(u64::MAX),
        };
        let signature = self.answered_handing(&request, module, Answer::signed)?;
        let pkcs7 = certificate.detached_by(module, &signature)?;
        let length = signature_length(pkcs7.len())?;
        let mut signed = Vec::with_capacity(module.len() + pkcs7.len() + 12 + MAGIC.len());
        signed.extend_from_slice(module);
        signed.extend_from_slice(&pkcs7);
        // algo, hash, id_type, signer_len, key_id_len, three bytes of
        // padding, and the signature's length, big-endian.
        signed.extend_from_slice(&[0, 0, PKCS7, 0, 0, 0, 0, 0]);
        signed.extend_from_slice(&length);
        signed.extend_from_slice(MAGIC);
        Ok(signed)
    }
}

/// `struct module_signature`'s `sig_len` for a signature `bytes` long: 32
/// bits, big-endian -- or [`Error::Long`] for a signature longer than they
/// can say.
fn signature_length(bytes: usize) -> Result<[u8; 4], Error> {
    u32::try_from(bytes)
        .map(u32::to_be_bytes)
        .map_err(|_| Error::Long)
}

#[cfg(test)]
mod tests {
    use super::signature_length;
    use crate::signing::Error;

    /// Verifies: REQ-SIGN-37. Technique: boundary. Oracle: specification.
    ///
    /// The kernel's `struct module_signature` says a signature's length in
    /// 32 bits, big-endian (`include/linux/module_signature.h`): the longest
    /// they hold is said, and one byte more -- or as long as a `usize` can
    /// say -- is refused, never cut short to a length the kernel would read
    /// a wrong signature by.
    #[test]
    fn a_module_signature_s_length_is_said_in_its_32_bits_or_refused() {
        assert_eq!(signature_length(0).expect("said"), [0; 4]);
        assert_eq!(signature_length(0x0102_0304).expect("said"), [1, 2, 3, 4]);
        let longest = usize::try_from(u32::MAX).expect("a usize of 32 bits or more");
        assert_eq!(signature_length(longest).expect("said"), [0xff; 4]);
        let past = longest.checked_add(1).expect("a usize of 64 bits");
        for length in [past, usize::MAX] {
            assert!(
                matches!(signature_length(length), Err(Error::Long)),
                "{length}"
            );
        }
    }
}
