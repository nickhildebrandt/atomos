// SPDX-License-Identifier: Apache-2.0

//! A key from another key: HKDF-SHA-256 (RFC 5869), the policy's
//! ([`crate::policy::KEY_DERIVATION`]), extract and expand,
//! with no salt and a label of its own for every use -- `atomos pool
//! <name>`, `atomos runtime vault` -- so that no two uses of one key ever
//! give the same bytes (the standard's section 3.1).
//!
//! Moved here from the vault and the engine (decision 0074), byte for byte:
//! a key derives what it derived.

/// The derivation refused: OpenSSL's HKDF refuses no output of the lengths
/// atomos asks for, and says why where it does.
#[derive(Debug, thiserror::Error)]
#[error("HKDF refused: {why}")]
pub struct Underived {
    /// What OpenSSL said.
    pub why: crate::Refused,
}

/// `into` filled with the key `from` gives under `label`: the same bytes
/// for the same key and label, every time, and bytes nobody without `from`
/// can foresee for any other.
///
/// # Errors
///
/// [`Underived`], where OpenSSL refused.
pub fn subkey(from: &[u8], label: &[u8], into: &mut [u8]) -> Result<(), Underived> {
    // RFC 5869's both steps, with no salt -- which is a hash's length of
    // zeros, as the key was derived from the first.
    openssl::kdf::hkdf(
        crate::policy::KEY_DERIVATION.digest.md(),
        from,
        None,
        Some(label),
        openssl::kdf::HkdfMode::ExtractAndExpand,
        None,
        into,
    )
    .map_err(|why| Underived { why: why.into() })
}

#[cfg(test)]
mod tests {
    use super::subkey;

    #[test]
    fn rfc_5869_s_case_without_salt_or_label_comes_out() {
        // Appendix A.3: SHA-256, 22 bytes of 0x0b, no salt, no info.
        let mut okm = [0u8; 42];
        subkey(&[0x0b; 22], b"", &mut okm).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
             9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn a_label_is_the_key_openssl_s_own_command_derives_and_another_label_another() {
        // `openssl kdf -keylen 16 -kdfopt digest:SHA256 -kdfopt
        // hexkey:<32 bytes of 0x02> -kdfopt hexinfo:6777303100706f6f6c -kdfopt
        // mode:EXTRACT_AND_EXPAND HKDF`: the library's command line.
        let mut guid = [0u8; 16];
        subkey(&[2; 32], b"gw01\0pool", &mut guid).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(guid),
            "6bd13667434279012dd367839d0c33a7"
        );
        let mut other = [0u8; 16];
        subkey(&[2; 32], b"gw01\0pooL", &mut other).expect("derived");
        assert_ne!(guid, other);
    }

    #[test]
    fn a_length_hkdf_cannot_give_is_refused_with_what_openssl_said() {
        // RFC 5869: at most 255 times the hash's length.
        let mut far = vec![0u8; 255 * 32 + 1];
        let said = subkey(&[2; 32], b"label", &mut far)
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("HKDF refused: "), "{said}");
    }
}
