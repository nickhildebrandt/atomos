// SPDX-License-Identifier: Apache-2.0

//! The vault on an installed device (D-20261224-0120, decision 0258 as
//! amended by devicekey): the device's own unlock key, random and made at
//! installation, and the vault's master key wrapped under it.
//!
//! ```text
//! the kernel's generator --+
//!                          +--HKDF "atomos device key"--> the device's unlock key K
//! the TPM's generator -----+
//!
//! K --HKDF "atomos vault wrapping"--> the key the device's master wrap is sealed with
//! K --HKDF "atomos early key"-------> the early key (Q-399)
//! K --HKDF "atomos device vault"----> the device vault's key (Q-128)
//! K --HKDF "atomos pool <pool>"-----> each pool's key (Q-131)
//! ```
//!
//! The vault the image carries keeps the project's secrets for every
//! device of the image -- shared by what they are, a WLAN's passphrase, a
//! provider's password -- under its master key, wrapped under the image's
//! unlock key. A device keeps that master key wrapped under its own unlock
//! key instead ([`MasterWrap`]), made once by the installation, which opens
//! the image's vault once with what the administrators hand it and never
//! again; the entries stay in the image's vault, so a version that brings
//! new ones under the same master key reaches the device with no step at
//! all. Every key that is the device's own -- the early key, the device
//! vault's, each pool's -- is derived from its unlock key, never from the
//! master key two devices share: two devices of one image open each
//! other's disks with nothing.

use atomos_cryptography::{base64, seal};
use atomos_secret::{KEY, Key, SecretBox};

use crate::format::{self, Error};

/// The first line of a master wrap, which is also what its seal is bound
/// to: what it is, never which atomos wrote it (§13a).
const MAGIC: &str = "atomos device vault master";

/// A vault's master key, wrapped under a device's unlock key
/// ([`crate::Vault::wrapped_for`]): what an installed device keeps beside
/// the seal of its unlock key, on every ESP of its boot set. Nothing in it
/// is secret without the unlock key; nothing anyone holding the disk
/// writes in its place opens with it.
#[derive(Clone, PartialEq, Eq)]
pub struct MasterWrap(Vec<u8>);

impl std::fmt::Debug for MasterWrap {
    /// Its length alone, as the vault's own `Debug` keeps ciphertexts out of
    /// logs.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "MasterWrap({} bytes)", self.0.len())
    }
}

impl MasterWrap {
    /// The largest text read as a master wrap: its line, the base64 of its
    /// bytes, and their two line ends.
    pub const LARGEST: usize = MAGIC.len() + 2 + format::WRAPPED.div_ceil(3) * 4;

    /// `master` sealed under the key `device` wraps a master key with.
    pub(crate) fn sealed(master: &Key, device: &crate::UnlockKey) -> Result<Self, Error> {
        let wrapping = device.wrapping()?;
        let sealed = seal::seal(
            &wrapping,
            master.expose_secret().as_slice(),
            MAGIC.as_bytes(),
        )?;
        Ok(Self(sealed))
    }

    /// The master key it keeps, opened with `device`'s wrapping key.
    ///
    /// # Errors
    ///
    /// [`Error::DeviceMaster`] where it does not open: sealed under another
    /// device's key, or changed.
    pub(crate) fn opened(&self, device: &crate::UnlockKey) -> Result<Key, Error> {
        let opened = seal::unseal(&device.wrapping()?, &self.0, MAGIC.as_bytes())
            .map_err(|seal::Shut| Error::DeviceMaster)?;
        // A wrap of the right size opens to a key of the right size: told
        // as it is read, before any key is tried.
        Ok(SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            key.copy_from_slice(&opened.expose_secret()[..KEY]);
        }))
    }

    /// Whether it opens with `device`: what a start holds a wrap read
    /// beside a seal to before it takes that place, so that a wrap changed
    /// on one ESP of the boot set leaves the next for the start. The master
    /// key it opens to is wiped at once.
    ///
    /// # Errors
    ///
    /// [`Error::DeviceMaster`] where it does not open: sealed under another
    /// device's key, or changed.
    pub fn opens_with(&self, device: &crate::UnlockKey) -> Result<(), Error> {
        self.opened(device).map(drop)
    }

    /// The master wrap as a device keeps it: its line, and its bytes in
    /// base64.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{MAGIC}\n{}\n", base64::encode_unpadded(&self.0))
    }

    /// The master wrap `written` holds, read for its shape alone: what opens
    /// it is the unlock key's to say. ESPs are not signed, so these are any
    /// bytes whoever held the disk wrote.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for anything but its line, then a wrapped key in
    /// base64, then nothing.
    pub fn read(written: &str) -> Result<Self, Error> {
        let damaged = |what: &str| Error::Damaged {
            what: format!("the device's master wrap: {what}"),
        };
        let mut lines = written.split('\n');
        if lines.next() != Some(MAGIC) {
            return Err(damaged(&format!("the first line is not {MAGIC:?}")));
        }
        let wrapped = lines
            .next()
            .and_then(|line| base64::decode_unpadded(line).ok())
            .ok_or_else(|| damaged("the second line is no wrapped key in base64"))?;
        if wrapped.len() != format::WRAPPED {
            return Err(damaged(&format!(
                "the key is wrapped in {} bytes, where one is wrapped in {}",
                wrapped.len(),
                format::WRAPPED
            )));
        }
        if lines.next() != Some("") || lines.next().is_some() {
            return Err(damaged("it does not end after its two lines"));
        }
        Ok(Self(wrapped))
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::{KEY, SecretBox};
    use proptest::prelude::*;

    use super::{MAGIC, MasterWrap};
    use crate::{Error, UNLOCK_KEY, UnlockKey};

    fn device(byte: u8) -> UnlockKey {
        UnlockKey::unsealed(&[byte; UNLOCK_KEY]).expect("32 bytes")
    }

    /// Verifies: REQ-VAULT-284. Technique: state transition. Oracle:
    /// specification. A master wrap opens with the device key it was sealed
    /// under and with no other, read back from what it is written as.
    #[test]
    fn a_master_wrap_opens_with_its_device_s_key_alone() {
        let master = SecretBox::new(Box::new([5; KEY]));
        let wrap = MasterWrap::sealed(&master, &device(1)).expect("sealed");
        let written = wrap.written();
        assert!(written.starts_with(&format!("{MAGIC}\n")));
        assert!(
            written.len() <= MasterWrap::LARGEST,
            "{} > {}",
            written.len(),
            MasterWrap::LARGEST
        );
        let read = MasterWrap::read(&written).expect("read");
        assert_eq!(read, wrap);
        assert_eq!(
            read.opened(&device(1)).expect("opens").expose_secret(),
            &[5; KEY]
        );
        assert!(matches!(read.opened(&device(2)), Err(Error::DeviceMaster)));
        assert!(read.opens_with(&device(1)).is_ok());
        assert!(matches!(
            read.opens_with(&device(2)),
            Err(Error::DeviceMaster)
        ));
        // Sealed twice, twice another wrap: a nonce of its own each time.
        assert_ne!(
            MasterWrap::sealed(&master, &device(1)).expect("again"),
            wrap
        );
        assert_eq!(format!("{wrap:?}"), "MasterWrap(60 bytes)");
    }

    /// Verifies: REQ-VAULT-284. Technique: boundary. Oracle:
    /// specification. What is no master wrap is refused, naming what.
    #[test]
    fn what_is_no_master_wrap_is_refused_naming_what() {
        let wrap = MasterWrap::sealed(&SecretBox::new(Box::new([5; KEY])), &device(1))
            .expect("sealed")
            .written();
        let refused = |text: &str| match MasterWrap::read(text) {
            Err(Error::Damaged { what }) => what,
            other => panic!("refused: {other:?}"),
        };
        assert_eq!(
            refused(""),
            format!("the device's master wrap: the first line is not {MAGIC:?}")
        );
        assert!(refused(&format!("{MAGIC}\n!\n")).contains("no wrapped key in base64"));
        assert!(refused(&format!("{MAGIC}\nAAAA\n")).contains("wrapped in 3 bytes"));
        assert!(refused(&format!("{wrap}more\n")).contains("does not end after its two lines"));
        assert!(refused(wrap.trim_end()).contains("does not end after its two lines"));
        // A changed byte reads, and opens nothing.
        let line = wrap.lines().nth(1).expect("a line");
        let mut bytes = atomos_cryptography::base64::decode_unpadded(line).expect("base64");
        bytes[20] ^= 1;
        let changed = format!(
            "{MAGIC}\n{}\n",
            atomos_cryptography::base64::encode_unpadded(&bytes)
        );
        assert!(matches!(
            MasterWrap::read(&changed).expect("read").opened(&device(1)),
            Err(Error::DeviceMaster)
        ));
    }

    /// A master wrap's text of `bytes`, its character at `at` changed to
    /// `by` where `changed` says so.
    fn text_of(bytes: &[u8], (changed, at, by): (bool, prop::sample::Index, char)) -> String {
        let text = format!(
            "{MAGIC}\n{}\n",
            atomos_cryptography::base64::encode_unpadded(bytes)
        );
        if !changed {
            return text;
        }
        let mut characters: Vec<char> = text.chars().collect();
        let place = at.index(characters.len());
        characters[place] = by;
        characters.into_iter().collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-284. Technique: property. Oracle:
        /// invariant. A master wrap's text of any length of key, changed in
        /// any one character or not, is read as what it is written as, or
        /// refused; one of a wrapped key's length, unchanged, is read.
        #[test]
        fn any_wrap_s_text_reads_as_it_is_written_or_is_refused(
            bytes in prop_oneof![Just(crate::format::WRAPPED), 0..=80usize]
                .prop_flat_map(|length| prop::collection::vec(any::<u8>(), length)),
            change in (any::<bool>(), any::<prop::sample::Index>(), any::<char>()),
        ) {
            let text = text_of(&bytes, change);
            match MasterWrap::read(&text) {
                Ok(read) => prop_assert_eq!(read.written(), text),
                Err(_) => prop_assert!(change.0 || bytes.len() != crate::format::WRAPPED),
            }
        }
    }
}
