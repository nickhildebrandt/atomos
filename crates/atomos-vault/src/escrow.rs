// SPDX-License-Identifier: Apache-2.0

//! A device's unlock key, escrowed (D-20261224-0120; Q-486, roadmap M10.16):
//! what brings the key back where the TPM that sealed it is gone -- a new
//! mainboard -- wrapped at installation to the project's recovery key
//! (M18.28), by the vault's one wrapping to a key (age's `ssh-ed25519`
//! construction, decision 0060) under a label of its own.
//!
//! ```text
//! atomos device key escrow
//! device 25c5b3f206f602961b6b48e6feea86a1     <- the key's fingerprint
//! recipient SHA256:08lq… <share> <key>        <- the key, for each recipient
//! ```
//!
//! It travels with the disk, beside the seal on every ESP of the boot set:
//! the disk is what a device with a new mainboard keeps. Nobody but a
//! recipient's holder opens it -- not the image, whose key opens neither the
//! escrow nor the device's master wrap, nor the disk alone, nor another
//! device. What it opens is checked against the fingerprint it names, so
//! that an escrow written for another device is never taken for this one's.

use atomos_cryptography::base64;
use atomos_secret::{KEY, SecretBox};

use crate::administrator::recipient::{self, Stanza};
use crate::administrator::{self, PrivateKey, PublicKey};
use crate::format::Error;
use crate::unlock::UnlockKey;

/// The first line of an escrow: what it is, never which atomos wrote it
/// (§13a).
const MAGIC: &str = "atomos device key escrow";

/// What the line naming the device's key starts with.
const DEVICE: &str = "device ";

/// What a recipient's line starts with, as in a project's vault.
const RECIPIENT: &str = "recipient ";

/// What the key is wrapped under, so that a stanza of the escrow is never
/// one of a vault's key, nor one of any other use of the same recipient.
const LABEL: &[u8] = b"atomos device key escrow ssh-ed25519";

/// The most recipients an escrow is read with: the recovery key and the
/// administrators a project could ever hold `full`, generously.
const RECIPIENTS: usize = 64;

/// A device's unlock key escrowed to its recipients.
#[derive(Clone, PartialEq, Eq)]
pub struct Escrow {
    /// The fingerprint of the key it keeps.
    device: String,
    /// The key, wrapped to each recipient, by the recipient's fingerprint
    /// in the order written.
    recipients: Vec<(String, Stanza)>,
}

impl std::fmt::Debug for Escrow {
    /// The device it is for and its recipients, never a stanza.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Escrow")
            .field("device", &self.device)
            .field(
                "recipients",
                &self
                    .recipients
                    .iter()
                    .map(|(fingerprint, _)| fingerprint)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Escrow {
    /// `device` escrowed to each of `recipients`, in their order.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for no recipient or one named twice, or a key
    /// nothing can be wrapped to, or a machine that cannot wrap.
    pub fn sealed(device: &UnlockKey, recipients: &[PublicKey]) -> Result<Self, Error> {
        if recipients.is_empty() {
            return Err(Error::Unusable {
                what: "a device's key is escrowed to at least one recipient: the project's \
                       recovery key (Q-486)"
                    .to_owned(),
            });
        }
        let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            key.copy_from_slice(device.expose_secret());
        });
        let mut wrapped: Vec<(String, Stanza)> = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let fingerprint = recipient.fingerprint();
            if wrapped.iter().any(|(named, _)| *named == fingerprint) {
                return Err(Error::Unusable {
                    what: format!("the recipient {fingerprint} is named twice"),
                });
            }
            let stanza = recipient::wrap_under(recipient, LABEL, &key).map_err(refused(
                format!("the device's key could not be escrowed to {fingerprint}"),
            ))?;
            wrapped.push((fingerprint, stanza));
        }
        Ok(Self {
            device: device.fingerprint()?,
            recipients: wrapped,
        })
    }

    /// The fingerprint of the key it keeps.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// The escrow as it is written down.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = format!("{MAGIC}\n{DEVICE}{}\n", self.device);
        for (fingerprint, stanza) in &self.recipients {
            out.push_str(RECIPIENT);
            out.push_str(fingerprint);
            out.push(' ');
            out.push_str(&base64::encode_unpadded(&stanza.share));
            out.push(' ');
            out.push_str(&base64::encode_unpadded(&stanza.body));
            out.push('\n');
        }
        out
    }

    /// The escrow `written` holds, read for its shape alone. ESPs are not
    /// signed, so these are any bytes whoever held the disk wrote.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for anything but its line, the device's
    /// fingerprint, then one to 64 recipients' lines, each named
    /// once.
    pub fn read(written: &str) -> Result<Self, Error> {
        let damaged = |what: String| Error::Damaged {
            what: format!("the device key's escrow: {what}"),
        };
        let body = written
            .strip_suffix('\n')
            .ok_or_else(|| damaged("it does not end with a line's end".to_owned()))?;
        let mut lines = body.split('\n');
        if lines.next() != Some(MAGIC) {
            return Err(damaged(format!("the first line is not {MAGIC:?}")));
        }
        let device = lines
            .next()
            .and_then(|line| line.strip_prefix(DEVICE))
            .filter(|device| {
                device.len() == 32
                    && device
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or_else(|| {
                damaged("the second line is not `device ` and 32 hexadecimal digits".to_owned())
            })?;
        let mut recipients: Vec<(String, Stanza)> = Vec::new();
        for line in lines {
            let (fingerprint, share, body) = line
                .strip_prefix(RECIPIENT)
                .and_then(|recipient| {
                    let mut words = recipient.split(' ');
                    match (words.next(), words.next(), words.next(), words.next()) {
                        (Some(fingerprint), Some(share), Some(body), None) => {
                            Some((fingerprint, share, body))
                        }
                        _ => None,
                    }
                })
                .ok_or_else(|| {
                    damaged(
                        "a line is not `recipient `, a fingerprint, the share and the key"
                            .to_owned(),
                    )
                })?;
            if !fingerprint.starts_with("SHA256:") {
                return Err(damaged(format!(
                    "{fingerprint:?} is not a key's fingerprint, `SHA256:...`"
                )));
            }
            let (Some(share), Some(body)) = (
                base64::decode_unpadded(share).ok(),
                base64::decode_unpadded(body).ok(),
            ) else {
                return Err(damaged(format!(
                    "the recipient {fingerprint}'s line is not base64"
                )));
            };
            if recipients.iter().any(|(named, _)| named == fingerprint) {
                return Err(damaged(format!(
                    "the recipient {fingerprint} is named twice"
                )));
            }
            recipients.push((fingerprint.to_owned(), Stanza { share, body }));
            if recipients.len() > RECIPIENTS {
                return Err(damaged(format!(
                    "it names more than {RECIPIENTS} recipients"
                )));
            }
        }
        if recipients.is_empty() {
            return Err(damaged("it names no recipient".to_owned()));
        }
        Ok(Self {
            device: device.to_owned(),
            recipients,
        })
    }

    /// The device's unlock key, opened with `holder`'s private key -- only
    /// where it is the key whose fingerprint the escrow names.
    ///
    /// # Errors
    ///
    /// [`Error::Escrowed`] where the escrow is wrapped to no key of
    /// `holder`'s; [`Error::Damaged`] where `holder`'s stanza does not open,
    /// or opens to a key the escrow does not name.
    pub fn opened(&self, holder: &PrivateKey) -> Result<UnlockKey, Error> {
        let fingerprint = holder
            .public()
            .map_err(refused("the holder's public key".to_owned()))?
            .fingerprint();
        let stanza = self
            .recipients
            .iter()
            .find(|(named, _)| *named == fingerprint)
            .map(|(_, stanza)| stanza)
            .ok_or_else(|| Error::Escrowed {
                fingerprint: fingerprint.clone(),
                device: self.device.clone(),
            })?;
        let damaged = |what: &str| Error::Damaged {
            what: format!("the device key's escrow: {what}"),
        };
        let key = recipient::unwrap_under(holder, LABEL, stanza)
            .ok_or_else(|| damaged(&format!("the stanza for {fingerprint} does not open")))?;
        let key = UnlockKey::unsealed(key.expose_secret())?;
        if key.fingerprint()? != self.device {
            return Err(damaged(&format!(
                "it opens to a key that is not the device {}'s",
                self.device
            )));
        }
        Ok(key)
    }
}

/// What an administrator's key could not do, said as `what` it was for:
/// `map_err`'s argument wherever OpenSSL refuses such a key only with the
/// machine.
fn refused(what: String) -> impl FnOnce(administrator::Error) -> Error {
    move |error| Error::Unusable {
        what: format!("{what}: {}", atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Escrow, LABEL, MAGIC};
    use crate::administrator::PrivateKey;
    use crate::administrator::recipient;
    use crate::{Error, UNLOCK_KEY, UnlockKey};

    fn device(byte: u8) -> UnlockKey {
        UnlockKey::unsealed(&[byte; UNLOCK_KEY]).expect("32 bytes")
    }

    /// Verifies: REQ-VAULT-285. Technique: state transition. Oracle:
    /// specification. Escrowed to the recovery key, the device's key comes
    /// back with that key's private half alone, read back from what it is
    /// written as; another key is told it is no recipient.
    #[test]
    fn the_escrow_opens_with_its_recipient_s_key_alone() {
        let recovery = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("another");
        let escrow =
            Escrow::sealed(&device(3), &[recovery.public().expect("public")]).expect("sealed");
        let written = escrow.written();
        assert!(written.starts_with(&format!(
            "{MAGIC}\ndevice {}\nrecipient {} ",
            device(3).fingerprint().expect("a fingerprint"),
            recovery.public().expect("public").fingerprint()
        )));
        let read = Escrow::read(&written).expect("read");
        assert_eq!(read, escrow);
        assert_eq!(
            read.device(),
            device(3).fingerprint().expect("a fingerprint")
        );
        let opened = read.opened(&recovery).expect("it opens");
        assert_eq!(opened.expose_secret(), &[3; UNLOCK_KEY]);
        assert!(matches!(
            read.opened(&other),
            Err(Error::Escrowed { fingerprint, .. })
                if fingerprint == other.public().expect("public").fingerprint()
        ));
        assert!(format!("{escrow:?}").starts_with("Escrow { device: "));
        assert!(!format!("{escrow:?}").contains("share"));
    }

    /// Verifies: REQ-VAULT-285. Technique: partition. Oracle:
    /// specification. No recipient, a recipient twice, a stanza changed, or
    /// one that opens to another device's key: each refused, naming what.
    #[test]
    fn an_escrow_that_cannot_hold_or_names_another_device_is_refused() {
        let recovery = PrivateKey::generate().expect("a key");
        let public = recovery.public().expect("public");
        assert!(matches!(
            Escrow::sealed(&device(3), &[]),
            Err(Error::Unusable { what }) if what.contains("at least one recipient")
        ));
        assert!(matches!(
            Escrow::sealed(&device(3), &[public.clone(), public.clone()]),
            Err(Error::Unusable { what }) if what.contains("named twice")
        ));
        let mut escrow = Escrow::sealed(&device(3), std::slice::from_ref(&public)).expect("sealed");
        // Another device's key under this device's name.
        let key = atomos_secret::SecretBox::new(Box::new([4; UNLOCK_KEY]));
        escrow.recipients[0].1 = recipient::wrap_under(&public, LABEL, &key).expect("wrapped");
        assert!(matches!(
            escrow.opened(&recovery),
            Err(Error::Damaged { what }) if what.contains("not the device")
        ));
        // A stanza changed opens nothing.
        escrow.recipients[0].1.body[0] ^= 1;
        assert!(matches!(
            escrow.opened(&recovery),
            Err(Error::Damaged { what }) if what.contains("does not open")
        ));
    }

    /// Verifies: REQ-VAULT-285. Technique: fault-injection (OpenSSL
    /// refusing an administrator's key, which no key a test can make
    /// causes). Oracle: specification. The refusal is said as the vault's
    /// own: what the key was for, then what OpenSSL said.
    #[test]
    fn a_key_openssl_refuses_is_said_with_what_it_was_for() {
        let refusal = crate::administrator::Error::Unusable {
            what: "the key's public half could not be read".to_owned(),
        };
        let said = super::refused("the holder's public key".to_owned())(refusal);
        assert!(
            matches!(
                &said,
                Error::Unusable { what }
                    if what == "the holder's public key: the key's public half could not be read"
            ),
            "{said:?}"
        );
    }

    /// Verifies: REQ-VAULT-285. Technique: boundary. Oracle:
    /// specification. What is no escrow is refused, naming what.
    #[test]
    fn what_is_no_escrow_is_refused_naming_what() {
        let recovery = PrivateKey::generate().expect("a key");
        let written = Escrow::sealed(&device(3), &[recovery.public().expect("public")])
            .expect("sealed")
            .written();
        let refused = |text: &str| match Escrow::read(text) {
            Err(Error::Damaged { what }) => what,
            other => panic!("refused: {other:?}"),
        };
        assert!(refused(written.trim_end()).contains("does not end with a line's end"));
        assert!(refused("\n").contains("the first line is not"));
        assert!(refused(&format!("{MAGIC}\ndevice 12\n")).contains("32 hexadecimal digits"));
        let head = format!("{MAGIC}\ndevice {}\n", "a".repeat(32));
        assert!(refused(&head).contains("names no recipient"));
        assert!(refused(&format!("{head}recipient x\n")).contains("is not `recipient `"));
        assert!(refused(&format!("{head}recipient md5:x AA AA\n")).contains("not a key's"));
        assert!(refused(&format!("{head}recipient SHA256:x ! AA\n")).contains("not base64"));
        let line = "recipient SHA256:x AAAA AAAA\n";
        assert!(refused(&format!("{head}{line}{line}")).contains("named twice"));
        let many = (0..=super::RECIPIENTS)
            .map(|number| format!("recipient SHA256:{number} AAAA AAAA\n"))
            .collect::<Vec<_>>()
            .concat();
        assert!(refused(&format!("{head}{many}")).contains("more than 64"));
    }

    /// `field`, base64 as an escrow writes it, with one bit of its decoded
    /// byte `at` changed -- `at` told its length in bytes --: still base64
    /// and of its length, no longer what was wrapped.
    fn flipped(field: &str, at: impl FnOnce(usize) -> usize) -> String {
        let mut bytes = atomos_cryptography::base64::decode_unpadded(field).expect("base64");
        let byte = at(bytes.len());
        bytes[byte] ^= 1;
        atomos_cryptography::base64::encode_unpadded(&bytes)
    }

    /// Verifies: REQ-VAULT-171, REQ-VAULT-285. Technique: fault-injection --
    /// the escrow's file as an ESP keeps it, its recipient's line damaged: a
    /// byte of it changed where it reads no more, a word of it gone, the
    /// ephemeral share's point changed, the wrapped key's first byte and its
    /// tag changed. Oracle: specification (decision 0060: an ephemeral
    /// X25519 agreement, HKDF-SHA-256 over both points, ChaCha20-Poly1305;
    /// Q-315): each is refused -- as damaged, naming what, where it reads no
    /// more; as a stanza that does not open, naming its recipient, where it
    /// reads --, the key in nothing that is said; the file is left as it
    /// is, and whole again it opens to the device's key.
    #[test]
    fn an_escrow_whose_recipient_line_is_damaged_opens_nothing() {
        use atomos_testkit_programs::faults::changed;

        let recovery = PrivateKey::generate().expect("a key");
        let fingerprint = recovery.public().expect("public").fingerprint();
        let written = Escrow::sealed(&device(3), &[recovery.public().expect("public")])
            .expect("sealed")
            .written();
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("escrow");
        let line = written.lines().nth(2).expect("the recipient's line");
        let words: Vec<&str> = line.split(' ').collect();
        let (share, body) = (words[2], words[3]);
        let opened = |text: &str| {
            std::fs::write(&file, text).expect("written");
            let read = std::fs::read_to_string(&file).expect("read");
            let said = Escrow::read(&read).and_then(|escrow| escrow.opened(&recovery));
            assert_eq!(
                std::fs::read_to_string(&file).expect("read"),
                text,
                "left as it is"
            );
            said
        };
        let refused = |said: Result<UnlockKey, Error>| match said {
            Err(Error::Damaged { what }) => {
                assert!(!what.contains("030303"), "{what}");
                what
            }
            other => panic!("refused: {other:?}"),
        };
        // A byte changed where the line no longer reads: the space after
        // the share made a `!`, three words where four are.
        std::fs::write(&file, &written).expect("written");
        let at = written.find(share).expect("the share");
        changed(&file, at + share.len());
        let damaged = std::fs::read_to_string(&file).expect("read");
        assert_ne!(damaged, written);
        assert_eq!(
            refused(opened(&damaged)),
            "the device key's escrow: a line is not `recipient `, a fingerprint, the share and \
             the key"
        );
        let unopened =
            format!("the device key's escrow: the stanza for {fingerprint} does not open");
        for (part, text) in [
            ("a word gone", written.replace(&format!(" {body}"), "")),
            ("the share", written.replace(share, &flipped(share, |_| 0))),
            ("the key", written.replace(body, &flipped(body, |_| 0))),
            (
                "the tag",
                written.replace(body, &flipped(body, |length| length - 1)),
            ),
        ] {
            assert_ne!(text, written, "{part}");
            let what = refused(opened(&text));
            if part == "a word gone" {
                assert!(what.contains("is not `recipient `"), "{part}: {what}");
            } else {
                assert_eq!(what, unopened, "{part}");
            }
        }
        assert_eq!(
            opened(&written).expect("whole").expose_secret(),
            &[3; UNLOCK_KEY]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-285. Technique: property. Oracle:
        /// invariant. Any text is read as what it is written as, or refused.
        #[test]
        fn any_text_reads_as_it_is_written_or_is_refused(
            text in "atomos device key escrow\ndevice [0-9a-f]{32}\n\
                     (recipient SHA256:[A-Za-z0-9+/]{1,8} [A-Za-z0-9+/]{2,8} \
                     [A-Za-z0-9+/]{2,8}\n){0,3}|(.{0,40}\n){0,4}",
        ) {
            if let Ok(read) = Escrow::read(&text) {
                prop_assert_eq!(read.written(), text);
            }
        }
    }
}
