// SPDX-License-Identifier: Apache-2.0

//! What an image says it is, as the build wrote it into its `os-release`
//! and so into its UKI's signed `.osrel` (decision 0078, amended
//! 2026-12-23): its version, `IMAGE_VERSION` -- the moment of its inputs
//! -- and the digest of what it declares of whom its machine trusts and how
//! it brakes ([`atomos_brake::declaration::FIELD`]).
//!
//! The version a machine runs is read from the running system's own
//! `/usr/lib/os-release` ([`FILE`]), on the root dm-verity verifies against
//! the root hash of the UKI's signed command line, never from the name of a
//! file on the ESP; and the writer holds an update's manifest to what the
//! UKI it brings says ([`Stated::of_uki`]). One reader for both, and for
//! the version PID 1 says at start: [`atomos_boot_disk::slot::field`], after `os-release(5)`.

/// Where the running system's `os-release` is, under the root: in `/usr`,
/// which dm-verity verifies. `/etc/os-release` is the image's link to it.
pub const FILE: &str = "usr/lib/os-release";

use atomos_boot_disk::slot::{VERSION, field};

/// What an image's `os-release` says of it that an update is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stated {
    /// Its version, `IMAGE_VERSION`, where it names one written as a
    /// version is (`20261209t0130z`, [`atomos_update_interface::is_version`]).
    pub version: Option<String>,
    /// The SHA-256 of its declaration, where it carries one in lowercase
    /// hexadecimal ([`atomos_brake::declaration::FIELD`]).
    pub declaration: Option<[u8; 32]>,
}

impl Stated {
    /// What `text`, an `os-release`, says. A version not written as one
    /// is, or a digest that is no SHA-256 in hexadecimal, is none.
    #[must_use]
    pub fn read(text: &str) -> Self {
        Self {
            version: field(text, VERSION)
                .filter(|version| atomos_update_interface::is_version(version))
                .map(str::to_owned),
            declaration: field(text, atomos_brake::declaration::FIELD)
                .and_then(atomos_update_interface::sha256),
        }
    }

    /// What the UKI `uki` says in its signed `.osrel`: none where it is no
    /// UKI with one, or its `.osrel` is not text.
    #[must_use]
    pub fn of_uki(uki: &[u8]) -> Option<Self> {
        let release =
            atomos_boot_disk::uki::carried(uki, atomos_boot_disk::uki::Section::OsRelease).ok()?;
        Some(Self::read(std::str::from_utf8(release).ok()?))
    }
}

/// The root hash the signed command line of the UKI `uki` names
/// (`roothash=`), as PID 1 reads it ([`atomos_image_names::parameter`]):
/// what the system it starts is verified against. Nothing for bytes that are
/// no UKI with one.
#[must_use]
pub fn root_hash(uki: &[u8]) -> Option<[u8; 32]> {
    let line = atomos_boot_disk::uki::carried(uki, atomos_boot_disk::uki::Section::Cmdline).ok()?;
    let named = atomos_image_names::parameter(
        std::str::from_utf8(line).ok()?,
        atomos_image_names::ROOT_HASH,
    )?;
    atomos_hexadecimal::decode(named).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Stated, field};

    #[test]
    fn an_image_s_release_says_its_version_and_its_declaration() {
        let digest = [7u8; 32];
        let text = format!(
            "PRETTY_NAME=\"atomos\"\n# a comment\n\nIMAGE_ID=office\nIMAGE_VERSION=\
             20261223t0640z\nATOMOS_DECLARATION_SHA256={}\n",
            atomos_hexadecimal::encode(digest)
        );
        assert_eq!(
            Stated::read(&text),
            Stated {
                version: Some("20261223t0640z".to_owned()),
                declaration: Some(digest),
            }
        );
        assert_eq!(field(&text, "PRETTY_NAME"), Some("atomos"));
    }

    #[test]
    fn a_quoted_value_is_read_without_its_quotes_and_the_last_assignment_holds() {
        let text = "IMAGE_VERSION=20261101t0000z\nIMAGE_VERSION='20261223t0640z'\n";
        assert_eq!(field(text, "IMAGE_VERSION"), Some("20261223t0640z"));
        assert_eq!(
            Stated::read("IMAGE_VERSION=\"20261223t0640z\"").version,
            Some("20261223t0640z".to_owned())
        );
    }

    #[test]
    fn what_is_written_as_no_version_names_none() {
        for text in [
            "",
            "IMAGE_VERSION=",
            "IMAGE_VERSION=13",
            "IMAGE_VERSION=20261223t0640Z",
            "IMAGE_VERSION=20261223T0640",
            "VERSION_ID=20261223t0640z",
        ] {
            assert_eq!(Stated::read(text).version, None, "{text:?}");
        }
    }

    #[test]
    fn a_declaration_that_is_no_sha256_is_none() {
        for value in ["", "00", &"g".repeat(64), &"0".repeat(66), &"AB".repeat(32)] {
            let text = format!("ATOMOS_DECLARATION_SHA256={value}\n");
            assert_eq!(Stated::read(&text).declaration, None, "{value:?}");
        }
    }

    #[test]
    fn bytes_that_are_no_uki_say_nothing() {
        assert_eq!(Stated::of_uki(b"no image"), None);
        assert_eq!(super::root_hash(b"no image"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any moment written as the build writes a version is read back as
        /// itself, wherever its line stands among others.
        #[test]
        fn any_version_written_is_read_back(
            (year, month, day, hour, minute) in (2026u32..2100, 1u32..=12, 1u32..=28, 0u32..24, 0u32..60),
            before in "[A-Z_]{1,12}=[a-z0-9 ]{0,12}",
        ) {
            let version = format!("{year:04}{month:02}{day:02}t{hour:02}{minute:02}z");
            let text = format!("{before}\nIMAGE_VERSION={version}\n{before}\n");
            prop_assert_eq!(Stated::read(&text).version, Some(version));
        }

        /// No text makes the reader fail: it says what it reads or nothing.
        #[test]
        fn any_text_reads(text in ".{0,200}") {
            let stated = Stated::read(&text);
            if let Some(version) = stated.version {
                prop_assert!(atomos_update_interface::is_version(&version));
            }
        }
    }
}
