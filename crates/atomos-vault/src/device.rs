// SPDX-License-Identifier: Apache-2.0

//! The vault on an installed device (D-20261224-0120, decision 0258 as
//! amended by devicekey and devicekeypassphrase): the device's own unlock
//! key, random and made at installation, the vault's master key wrapped
//! under it, and -- where a passphrase opens the vault -- the device's key
//! wrapped under the image's unlock key that passphrase gives.
//!
//! ```text
//! the kernel's generator --+
//!                          +--HKDF "atomos device key"--> the device's unlock key K
//! the TPM's generator -----+
//!
//! the image's unlock key --HKDF "atomos device key wrapping"--> the key K is wrapped with
//!                                                               (a passphrase's way alone)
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
//!
//! The device's key reaches a start one of two ways, the one the
//! installation ended with: the TPM keeps it sealed, or -- where a
//! passphrase opens the vault, typed or handed over by the hypervisor -- it
//! is wrapped under the image's unlock key ([`KeyWrap`]), which the
//! passphrase gives by the start's one Argon2id derivation. The image's
//! key opens that wrap and nothing else on the device; every device of the
//! image has a wrap of its own key, so the passphrase that opens one opens
//! each, and the key one gives opens no other device's disks.

use atomos_cryptography::seal;
use atomos_secret::{KEY, Key, SecretBox};

use crate::format::{self, Error};

/// The first line of a master wrap, which is also what its seal is bound
/// to: what it is, never which atomos wrote it (§13a).
const MAGIC: &str = "atomos device vault master";

/// The first line of a key wrap, which is also what its seal is bound to.
const KEY_MAGIC: &str = "atomos device unlock key";

/// What the key a device's unlock key is wrapped with is derived under,
/// from the image's unlock key.
const KEY_WRAPPING_LABEL: &[u8] = b"atomos device key wrapping";

/// The largest text read as a key of [`KEY`] bytes wrapped as a device
/// keeps it: its first line, the base64 of its sealed bytes, and their two
/// line ends.
const fn largest(magic: &str) -> usize {
    magic.len() + 2 + format::WRAPPED.div_ceil(3) * 4
}

/// A key wrapped as a device keeps it: its first line `magic`, then its
/// `sealed` bytes in base64.
fn written(magic: &str, sealed: &[u8]) -> String {
    format!(
        "{magic}\n{}\n",
        atomos_cryptography::base64::encode_unpadded(sealed)
    )
}

/// The sealed bytes of a key `what` wrapped as `written` -- its first line
/// `magic`, then a wrapped key in base64, then nothing -- read for its shape
/// alone: what opens it is a key's to say. ESPs are not signed, so these
/// are any bytes whoever held the disk wrote.
fn read(magic: &str, what: &str, written: &str) -> Result<Vec<u8>, Error> {
    let damaged = |why: &str| Error::Damaged {
        what: format!("{what}: {why}"),
    };
    let mut lines = written.split('\n');
    if lines.next() != Some(magic) {
        return Err(damaged(&format!("the first line is not {magic:?}")));
    }
    let wrapped = lines
        .next()
        .and_then(|text| atomos_cryptography::base64::decode_unpadded(text).ok())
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
    Ok(wrapped)
}

/// The [`KEY`] bytes `sealed` opens to under `key`, bound to `magic`:
/// `wrong` where it does not open. A wrap of the right size opens to a key
/// of the right size: told as it is read, before any key is tried.
fn opened(key: &Key, sealed: &[u8], magic: &str, wrong: Error) -> Result<Key, Error> {
    let opened = seal::unseal(key, sealed, magic.as_bytes()).map_err(|seal::Shut| wrong)?;
    Ok(SecretBox::init_with_mut(|into: &mut [u8; KEY]| {
        into.copy_from_slice(&opened.expose_secret()[..KEY]);
    }))
}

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
    pub const LARGEST: usize = largest(MAGIC);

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
        opened(&device.wrapping()?, &self.0, MAGIC, Error::DeviceMaster)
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
        written(MAGIC, &self.0)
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
        read(MAGIC, "the device's master wrap", written).map(Self)
    }
}

/// A device's unlock key, wrapped under the image's unlock key
/// ([`crate::Vault::key_wrapped_for`]): what the installation of a device
/// whose vault a passphrase opens -- typed, or handed over by the
/// hypervisor -- writes last, beside its master wrap and its escrow on every
/// ESP of its boot set, in place of the TPM's seal (D-20261224-0120). The
/// passphrase gives the image's key at every start; that key opens this
/// wrap, and the device's own key it holds opens the rest. Nothing in it is
/// secret without the image's key; nothing anyone holding the disk writes
/// in its place opens the device's master wrap.
#[derive(Clone, PartialEq, Eq)]
pub struct KeyWrap(Vec<u8>);

impl std::fmt::Debug for KeyWrap {
    /// Its length alone, as a master wrap's.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "KeyWrap({} bytes)", self.0.len())
    }
}

impl KeyWrap {
    /// The largest text read as a key wrap: its line, the base64 of its
    /// bytes, and their two line ends.
    pub const LARGEST: usize = largest(KEY_MAGIC);

    /// `device` sealed under the key `image` wraps a device's key with.
    pub(crate) fn sealed(
        device: &crate::UnlockKey,
        image: &crate::UnlockKey,
    ) -> Result<Self, Error> {
        let wrapping = image.derived_under(KEY_WRAPPING_LABEL, "the device key's wrapping key")?;
        let sealed = seal::seal(&wrapping, device.expose_secret(), KEY_MAGIC.as_bytes())?;
        Ok(Self(sealed))
    }

    /// The device's unlock key it keeps, opened with the key `image` wraps
    /// a device's key with.
    ///
    /// # Errors
    ///
    /// [`Error::DeviceKey`] where it does not open: sealed under another
    /// image's key, or changed.
    pub(crate) fn opened(&self, image: &crate::UnlockKey) -> Result<crate::UnlockKey, Error> {
        let wrapping = image.derived_under(KEY_WRAPPING_LABEL, "the device key's wrapping key")?;
        opened(&wrapping, &self.0, KEY_MAGIC, Error::DeviceKey).map(crate::UnlockKey::from_key)
    }

    /// The key wrap as a device keeps it: its line, and its bytes in
    /// base64.
    #[must_use]
    pub fn written(&self) -> String {
        written(KEY_MAGIC, &self.0)
    }

    /// The key wrap `written` holds, read for its shape alone: what opens it
    /// is the image's key's to say. ESPs are not signed, so these are any
    /// bytes whoever held the disk wrote.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for anything but its line, then a wrapped key in
    /// base64, then nothing.
    pub fn read(written: &str) -> Result<Self, Error> {
        read(KEY_MAGIC, "the device's key wrap", written).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::{KEY, SecretBox};
    use proptest::prelude::*;

    use super::{KEY_MAGIC, KEY_WRAPPING_LABEL, KeyWrap, MAGIC, MasterWrap};
    use crate::{Error, UNLOCK_KEY, UnlockKey};

    fn device(byte: u8) -> UnlockKey {
        UnlockKey::unsealed(&[byte; UNLOCK_KEY]).expect("32 bytes")
    }

    /// Verifies: REQ-VAULT-346. Technique: boundary. Oracle: the format's
    /// arithmetic. The largest text either wrap is read as is its first
    /// line, the base64 of the 60 sealed bytes and two line ends: 108 bytes
    /// for the master wrap, 106 for the key wrap -- worked out at run time
    /// as well as for the constants.
    #[test]
    fn the_largest_wrap_read_is_its_name_its_sealed_bytes_and_two_line_ends() {
        let (master, key) = (super::largest(MAGIC), super::largest(KEY_MAGIC));
        assert_eq!((master, key), (108, 106));
        assert_eq!((MasterWrap::LARGEST, KeyWrap::LARGEST), (master, key));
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

    /// A wrap's text of `bytes` under its first line `magic`, its character at `at` changed to
    /// `by` where `changed` says so.
    fn text_of(
        magic: &str,
        bytes: &[u8],
        (changed, at, by): (bool, prop::sample::Index, char),
    ) -> String {
        let text = format!(
            "{magic}\n{}\n",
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
            let text = text_of(MAGIC, &bytes, change);
            match MasterWrap::read(&text) {
                Ok(read) => prop_assert_eq!(read.written(), text),
                Err(_) => prop_assert!(change.0 || bytes.len() != crate::format::WRAPPED),
            }
        }
    }

    /// Verifies: REQ-VAULT-346. Technique: state transition. Oracle:
    /// specification. A key wrap opens with the image key it was sealed
    /// under to the device's key it keeps, read back from what it is
    /// written as, and with no other image's key; sealed twice, twice
    /// another wrap.
    #[test]
    fn a_key_wrap_opens_with_its_image_s_key_alone_to_its_device_s_key() {
        let wrap = KeyWrap::sealed(&device(1), &device(9)).expect("sealed");
        let written = wrap.written();
        assert!(written.starts_with(&format!("{KEY_MAGIC}\n")));
        assert!(
            written.len() <= KeyWrap::LARGEST,
            "{} > {}",
            written.len(),
            KeyWrap::LARGEST
        );
        let read = KeyWrap::read(&written).expect("read");
        assert_eq!(read, wrap);
        assert_eq!(
            read.opened(&device(9)).expect("opens").expose_secret(),
            &[1; UNLOCK_KEY]
        );
        // Another image's key: refused, never another device's key.
        assert!(matches!(read.opened(&device(8)), Err(Error::DeviceKey)));
        // The device's own key opens no wrap of itself: it is wrapped under
        // the image's alone.
        assert!(matches!(read.opened(&device(1)), Err(Error::DeviceKey)));
        assert_ne!(
            KeyWrap::sealed(&device(1), &device(9)).expect("again"),
            wrap
        );
        assert_eq!(format!("{wrap:?}"), "KeyWrap(60 bytes)");
        assert_eq!(KEY_WRAPPING_LABEL, b"atomos device key wrapping");
    }

    /// Verifies: REQ-VAULT-346. Technique: specification. Oracle: the
    /// seal's own construction, independent of the wrap: the wrap's bytes
    /// open under HKDF-SHA256 of the image's key under `atomos device key
    /// wrapping` (`openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt
    /// hexkey:<32 bytes of 0x09> -kdfopt info:'atomos device key wrapping'
    /// -kdfopt mode:EXTRACT_AND_EXPAND HKDF`), bound to its first line.
    #[test]
    fn a_key_wrap_is_the_device_s_key_sealed_under_the_image_s_key_s_derivation() {
        let wrap = KeyWrap::sealed(&device(1), &device(9)).expect("sealed");
        let line = wrap.written().lines().nth(1).expect("a line").to_owned();
        let sealed = atomos_cryptography::base64::decode_unpadded(&line).expect("base64");
        let derived = device(9)
            .derived_under(KEY_WRAPPING_LABEL, "the test's")
            .expect("derived");
        assert_eq!(
            hex::encode(derived.expose_secret()),
            "c2a1400cf90915fb15c143c16ac8e045fecadb408c092e19b11a550962a47c61"
        );
        let opened = atomos_cryptography::seal::unseal(&derived, &sealed, KEY_MAGIC.as_bytes())
            .expect("opens");
        assert_eq!(opened.expose_secret(), &[1; UNLOCK_KEY]);
    }

    /// Verifies: REQ-VAULT-346. Technique: partition. Oracle:
    /// specification. What is no key wrap is refused, naming what: no first
    /// line, another's first line -- a master wrap's among them --, no
    /// base64, a key wrapped in another length, a text cut short or
    /// running on.
    #[test]
    fn what_is_no_key_wrap_is_refused_naming_what() {
        let wrap = KeyWrap::sealed(&device(1), &device(9))
            .expect("sealed")
            .written();
        let refused = |text: &str| match KeyWrap::read(text) {
            Err(Error::Damaged { what }) => what,
            other => panic!("refused: {other:?}"),
        };
        let first = format!("the device's key wrap: the first line is not {KEY_MAGIC:?}");
        assert_eq!(refused(""), first);
        // A master wrap is no key wrap, and a key wrap no master wrap.
        let master = MasterWrap::sealed(&SecretBox::new(Box::new([5; KEY])), &device(1))
            .expect("sealed")
            .written();
        assert_eq!(refused(&master), first);
        assert!(matches!(
            MasterWrap::read(&wrap),
            Err(Error::Damaged { .. })
        ));
        assert!(refused(&format!("{KEY_MAGIC}\n!\n")).contains("no wrapped key in base64"));
        assert!(refused(&format!("{KEY_MAGIC}\nAAAA\n")).contains("wrapped in 3 bytes"));
        assert!(refused(&format!("{wrap}more\n")).contains("does not end after its two lines"));
        assert!(refused(wrap.trim_end()).contains("does not end after its two lines"));
        // Its two lines in the other order.
        let mut lines = wrap.lines();
        let (magic, key) = (lines.next().expect("one"), lines.next().expect("two"));
        assert_eq!(refused(&format!("{key}\n{magic}\n")), first);
        // Larger than the largest: read no further by the keyring, refused
        // here too.
        let oversized = format!("{KEY_MAGIC}\n{}\n", "A".repeat(KeyWrap::LARGEST));
        assert!(oversized.len() > KeyWrap::LARGEST);
        assert!(refused(&oversized).contains("wrapped in"));
        // A changed byte reads, and opens nothing.
        let mut bytes = atomos_cryptography::base64::decode_unpadded(key).expect("base64");
        bytes[20] ^= 1;
        let changed = format!(
            "{KEY_MAGIC}\n{}\n",
            atomos_cryptography::base64::encode_unpadded(&bytes)
        );
        assert!(matches!(
            KeyWrap::read(&changed).expect("read").opened(&device(9)),
            Err(Error::DeviceKey)
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-346. Technique: property. Oracle:
        /// invariant. A key wrap's text of any length of key, changed in
        /// any one character or not, is read as what it is written as, or
        /// refused; one of a wrapped key's length, unchanged, is read.
        #[test]
        fn any_key_wrap_s_text_reads_as_it_is_written_or_is_refused(
            bytes in prop_oneof![Just(crate::format::WRAPPED), 0..=80usize]
                .prop_flat_map(|length| prop::collection::vec(any::<u8>(), length)),
            change in (any::<bool>(), any::<prop::sample::Index>(), any::<char>()),
        ) {
            let text = text_of(KEY_MAGIC, &bytes, change);
            match KeyWrap::read(&text) {
                Ok(read) => prop_assert_eq!(read.written(), text),
                Err(_) => prop_assert!(change.0 || bytes.len() != crate::format::WRAPPED),
            }
        }
    }
}
