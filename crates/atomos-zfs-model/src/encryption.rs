// SPDX-License-Identifier: Apache-2.0

//! Follows `zfs`: `include/sys/fs/zfs.h`, `module/zcommon/zfs_prop.c`; read
//! and written anew, no line translated: only the encryption atomos makes.
//!
//! The encryption a dataset is made with: of ZFS's (`enum zio_encrypt`,
//! `<sys/fs/zfs.h>`, OpenZFS 2.4.5), the one `encryption=on` means, and the
//! one atomos makes. Read from the word a unit names it by before anything
//! is asked of ZFS, so that a dataset is never made with another.

/// An encryption atomos makes a dataset with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "zio_encrypt")]
pub enum Encryption {
    /// `aes-256-gcm`, `ZIO_CRYPT_AES_256_GCM`.
    Aes256Gcm,
}

impl Encryption {
    /// The encryption ZFS names `word`, as a property's value; none for one
    /// atomos does not make.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        (word == Self::Aes256Gcm.word()).then_some(Self::Aes256Gcm)
    }

    /// The word ZFS names it by, as a property's value.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Encryption;

    /// Verifies: REQ-ZFS-7. Technique: equivalence partitioning of an
    /// encryption's name. Oracle: `zfs_prop_init`'s table of `encryption`'s
    /// values (`zfs_prop.c`, OpenZFS 2.4.5).
    #[test]
    fn the_one_encryption_made_is_the_one_its_word_names() {
        assert_eq!(
            Encryption::named("aes-256-gcm"),
            Some(Encryption::Aes256Gcm)
        );
        assert_eq!(Encryption::Aes256Gcm.word(), "aes-256-gcm");
        for other in ["aes-128-ccm", "aes-256-ccm", "on", "off", ""] {
            assert_eq!(Encryption::named(other), None, "{other}");
        }
    }
}
