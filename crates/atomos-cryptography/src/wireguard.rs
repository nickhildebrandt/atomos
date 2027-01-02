// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`'s keys, each as `wg` writes it: 32 bytes in standard base64,
//! 44 characters with one `=` at the end -- a pair of X25519 (RFC 7748), and
//! the preshared key a pair of peers mixes into its handshake (the protocol's
//! Noise `IKpsk2`; decision 0066 as amended 2026-12-20, R-50).
//!
//! Neither type is shown, written or serialised: no `Display`, no `Serialize`,
//! and a `Debug` that says the public half alone. A private half or a
//! preshared key leaves this module only as [`atomos_secret::SecretString`],
//! which wipes itself and prints nothing of itself (decision 0156): where it
//! goes is the caller's one deliberate step, never a `format!` of the type.
//!
//! The pairs of the test world (Q-251) are here beside the others, as a key
//! everybody can make is a key all the same: the SHA-256 of a phrase and the
//! names it is made for, clamped -- the same at every run, so that a test
//! image is made once and kept, and a project's fixture can name the public
//! half of a device whose private half only the test world makes.

use atomos_secret::SecretString;

use crate::key::{x25519_clamped, x25519_made, x25519_public};
use crate::policy::keys::KeyKind;

/// The bytes of a key, either kind.
const KEY: usize = 32;

/// What a key's text is: 32 bytes in standard base64.
const TEXT: usize = 44;

atomos_error::error! {
    /// Why a key is not made or not read.
    #[derive(Debug)]
    pub enum Error {
        /// The machine produced no randomness, or OpenSSL would not take the
        /// scalar.
        #[error("{what} failed: {why}")]
        Unusable {
            /// What was being done.
            what: &'static str,
            /// What the library said.
            why: String,
        },
        /// The register makes the kind's keys of another algorithm than
        /// X25519, or makes none of them, or the machine produced no randomness.
        #[error(transparent)]
        Unmade(#[from] crate::random::Unmade),
        /// The text is no key as `wg` writes one.
        #[error("not a WireGuard key: {why}")]
        NotAKey {
            /// What it is instead.
            why: &'static str,
        },
    }
}

/// [`Error::Unusable`] for `what`, with what the library said.
fn unusable<E: std::error::Error>(what: &'static str) -> impl FnOnce(E) -> Error {
    move |error| Error::Unusable {
        what,
        why: atomos_error::said(&error),
    }
}

/// A key pair: the private half, as `wg genkey` prints it, and the public
/// half, as `wg pubkey` prints it.
pub struct Pair {
    /// The private half.
    private: SecretString,
    /// The public half.
    public: String,
}

impl std::fmt::Debug for Pair {
    /// Without the private half: a `Debug` that printed it would put a
    /// private key in a log the first time somebody wrote `dbg!`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Pair {
    /// A pair nobody has seen before, of the register's `kind`
    /// ([`crate::policy::keys`]): 32 bytes of OpenSSL's randomness for what
    /// stays secret, clamped as `wg genkey` clamps them (RFC 7748 section
    /// 5), by [`x25519_made`], and the curve's base point multiplied by them.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where `kind`'s keys are no X25519 keys atomos makes
    /// or the machine produced no randomness; [`Error::Unusable`] where
    /// OpenSSL would not take the scalar.
    pub fn made(kind: KeyKind) -> Result<Self, Error> {
        Self::of(&x25519_made(kind)?)
    }

    /// The pair of the test's own device on the network `network` (Q-251):
    /// the SHA-256 of a phrase and the network's name, clamped. A key
    /// everybody can make: only a test image lets it in.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL would not take the scalar.
    pub fn the_tests(network: &str) -> Result<Self, Error> {
        Self::framed(&[network.as_bytes()])
    }

    /// The pair the test world makes for the device `device` a project lets
    /// in on the network `network` (Q-251): the SHA-256 of the test's phrase,
    /// the network's name and the device's, clamped -- a third field, so
    /// that no device's pair is the test's own of any network. A fixture
    /// names its public half; the test world alone makes its private one,
    /// and a key everybody can make is let in only by a fixture.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL would not take the scalar.
    pub fn the_test_world_s(network: &str, device: &str) -> Result<Self, Error> {
        Self::framed(&[network.as_bytes(), device.as_bytes()])
    }

    /// The test world's pair of `fields`, framed under its phrase.
    fn framed(fields: &[&[u8]]) -> Result<Self, Error> {
        let mut secret = atomos_secret::Key::new(Box::new(crate::digest::framed(
            "atomos test device",
            fields,
        )));
        x25519_clamped(secret.expose_secret_mut());
        Self::of(&secret)
    }

    /// The pair of a clamped scalar.
    fn of(secret: &atomos_secret::Key) -> Result<Self, Error> {
        let public = x25519_public(secret.expose_secret())
            .map_err(unusable("the public half of a WireGuard key"))?;
        Ok(Self {
            public: crate::base64::encode(&public),
            private: SecretString::from(crate::base64::encode(secret.expose_secret())),
        })
    }

    /// A pair from a private half somebody already has, as `wg genkey`
    /// writes one -- its public half derived again, never trusted from a
    /// file beside it.
    ///
    /// # Errors
    ///
    /// [`Error::NotAKey`] for text that is not 32 bytes in standard base64;
    /// [`Error::Unusable`] where OpenSSL would not take the scalar.
    pub fn kept(private: &str) -> Result<Self, Error> {
        let decoded = secret_bytes(private.trim())?;
        let mut secret = atomos_secret::Key::default();
        secret
            .expose_secret_mut()
            .copy_from_slice(decoded.expose_secret());
        let public = x25519_public(secret.expose_secret())
            .map_err(unusable("the public half of a WireGuard key"))?;
        Ok(Self {
            public: crate::base64::encode(&public),
            private: SecretString::from(private.trim()),
        })
    }

    /// The public half, as `wg pubkey` prints it.
    #[must_use]
    pub fn public(&self) -> &str {
        &self.public
    }

    /// The private half, as `wg genkey` prints it: for the one place that
    /// keeps it -- the vault, for a server's or a link's end; the device,
    /// shown once, for a foreign device's (Q-487).
    #[must_use]
    pub const fn private(&self) -> &SecretString {
        &self.private
    }
}

/// A preshared key: 32 bytes of randomness a pair of peers mixes into every
/// handshake (`wg genpsk`), so that a tunnel recorded today is not read back
/// by a quantum computer that breaks X25519 (decision 0066).
pub struct PresharedKey(SecretString);

impl std::fmt::Debug for PresharedKey {
    /// Nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("PresharedKey")
    }
}

impl PresharedKey {
    /// A key nobody has seen before, from OpenSSL's randomness for what
    /// stays secret, as `wg genpsk` makes one.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the machine produced no randomness.
    pub fn made() -> Result<Self, Error> {
        let mut secret = atomos_secret::Key::default();
        crate::random::private(secret.expose_secret_mut())
            .map_err(unusable("randomness for a WireGuard preshared key"))?;
        Ok(Self(SecretString::from(crate::base64::encode(
            secret.expose_secret(),
        ))))
    }

    /// The key `text` writes, as `wg genpsk` prints one; the white space
    /// around it is a line's, not the key's.
    ///
    /// # Errors
    ///
    /// [`Error::NotAKey`] for text that is not 32 bytes in standard base64.
    pub fn read(text: &str) -> Result<Self, Error> {
        let text = text.trim();
        secret_bytes(text)?;
        Ok(Self(SecretString::from(text)))
    }

    /// Its text, as `wg genpsk` prints it.
    #[must_use]
    pub const fn text(&self) -> &SecretString {
        &self.0
    }
}

/// The 32 bytes `text` writes in standard base64, in secret memory.
fn secret_bytes(text: &str) -> Result<atomos_secret::Bytes, Error> {
    if text.len() != TEXT {
        return Err(Error::NotAKey {
            why: "not 44 characters, as 32 bytes are in base64",
        });
    }
    let decoded = crate::base64::decode_secret(text).map_err(|_| Error::NotAKey {
        why: "not base64, as `wg` writes a key",
    })?;
    if decoded.expose_secret().len() != KEY {
        return Err(Error::NotAKey {
            why: "not 32 bytes, as a WireGuard key is",
        });
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::{Error, Pair, PresharedKey, unusable};
    use crate::key::{x25519_clamped as clamped, x25519_public};
    use crate::policy::keys::KeyKind;

    /// A key's 32 bytes from its base64.
    fn decoded(text: &str) -> [u8; 32] {
        crate::base64::decode(text)
            .expect("base64")
            .try_into()
            .expect("32 bytes")
    }

    /// Verifies: decision 0066 (X25519, as `wg genkey` makes a key).
    /// Technique: property over fresh pairs. Oracle: RFC 7748 section 5
    /// (a scalar is clamped) and section 6.1 (the public half is the base
    /// point times it).
    #[test]
    fn a_made_pair_is_clamped_and_its_halves_belong_together() {
        let pair = Pair::made(KeyKind::WireGuardPeer).expect("randomness");
        assert_eq!(pair.private().expose_secret().len(), 44);
        assert_eq!(pair.public().len(), 44);
        let private = decoded(pair.private().expose_secret());
        let mut again = private;
        clamped(&mut again);
        assert_eq!(private, again, "clamped as wg genkey clamps");
        assert_eq!(
            crate::base64::encode(&x25519_public(&private).expect("derived")),
            pair.public()
        );
        assert_ne!(
            Pair::made(KeyKind::WireGuardPeer)
                .expect("randomness")
                .private()
                .expose_secret(),
            pair.private().expose_secret(),
            "fresh every time"
        );
    }

    /// Verifies: decision 0156 (a secret prints nothing of itself).
    /// Technique: partition over the two types. Oracle: the decision.
    #[test]
    fn a_pair_or_a_preshared_key_shown_for_debugging_shows_no_secret() {
        let pair = Pair::made(KeyKind::WireGuardPeer).expect("randomness");
        assert_eq!(
            format!("{pair:?}"),
            format!("Pair {{ public: {:?}, .. }}", pair.public())
        );
        let preshared = PresharedKey::made().expect("randomness");
        assert_eq!(format!("{preshared:?}"), "PresharedKey");
    }

    /// Verifies: Q-251 (the test world's keys, the same at every run, one a
    /// network and one a device). Technique: metamorphic -- the same names
    /// twice, another network, another device, the network alone. Oracle:
    /// equal names give equal pairs, and any other name another; every
    /// pair's halves belong together and its scalar is clamped (RFC 7748).
    #[test]
    fn the_test_world_s_pairs_are_the_same_at_every_run_and_one_a_name() {
        let vpn = Pair::the_tests("vpn").expect("made");
        let again = Pair::the_tests("vpn").expect("made");
        assert_eq!(
            (vpn.private().expose_secret(), vpn.public()),
            (again.private().expose_secret(), again.public())
        );
        assert_ne!(vpn.public(), Pair::the_tests("lab").expect("made").public());
        let sensor = Pair::the_test_world_s("vpn", "sensor-hall").expect("made");
        assert_eq!(
            sensor.public(),
            Pair::the_test_world_s("vpn", "sensor-hall")
                .expect("made")
                .public()
        );
        // The pairs as an independent X25519 -- Python's `cryptography` over
        // the same framing -- makes them: what the vaulted project writes
        // for its sensor and the test's own device stands on.
        assert_eq!(
            sensor.public(),
            "1D/Om9uiKO+wSoe5Ki6wwVwcFSh25GCL7uiAVG+iKCM="
        );
        assert_eq!(vpn.public(), "9S6czBELQpvpdj7HGvt1GDzP28Qnx9GQ16eNXhdTvDI=");
        for other in [
            Pair::the_test_world_s("vpn", "camera").expect("made"),
            Pair::the_test_world_s("lab", "sensor-hall").expect("made"),
            vpn,
        ] {
            assert_ne!(sensor.public(), other.public());
        }
        // Its secret is the framed digest of the names (section 13 of
        // CONTRIBUTING), never a digest of a sentence built around them.
        let mut sentence = crate::digest::content(b"atomos test device: vpn");
        clamped(&mut sentence);
        assert_ne!(
            Pair::the_tests("vpn")
                .expect("made")
                .private()
                .expose_secret(),
            crate::base64::encode(&sentence)
        );
        for pair in [again, sensor] {
            let kept = Pair::kept(pair.private().expose_secret()).expect("a key");
            assert_eq!(kept.public(), pair.public(), "its halves belong together");
            let private = decoded(pair.private().expose_secret());
            let mut clamped_again = private;
            clamped(&mut clamped_again);
            assert_eq!(private, clamped_again);
        }
    }

    /// Verifies: a key read is a key as `wg` writes one, and nothing else.
    /// Technique: partition and boundary of the text -- 43, 44 and 45
    /// characters, base64 that is none, 44 characters of fewer bytes, the
    /// white space of a line. Oracle: wg(8) ("base64 ... 32 bytes").
    #[test]
    fn a_key_read_is_32_bytes_in_base64_and_its_line_s_white_space_is_no_part_of_it() {
        let made = PresharedKey::made().expect("randomness");
        let text = made.text().expose_secret();
        let read = PresharedKey::read(&format!("  {text}\n")).expect("its line");
        assert_eq!(read.text().expose_secret(), text);
        let pair = Pair::made(KeyKind::WireGuardPeer).expect("randomness");
        let kept = Pair::kept(&format!("{}\n", pair.private().expose_secret())).expect("a key");
        assert_eq!(kept.public(), pair.public());
        assert_eq!(
            kept.private().expose_secret(),
            pair.private().expose_secret()
        );
        for (wrong, why) in [
            (
                text.get(..43).expect("43 characters"),
                "not 44 characters, as 32 bytes are in base64",
            ),
            (
                &*format!("{text}A"),
                "not 44 characters, as 32 bytes are in base64",
            ),
            (
                "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!=",
                "not base64, as `wg` writes a key",
            ),
            (
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                "not 32 bytes, as a WireGuard key is",
            ),
        ] {
            for refused in [
                PresharedKey::read(wrong).map(|_| ()),
                Pair::kept(wrong).map(|_| ()),
            ] {
                let said = refused.map_err(|error| atomos_error::said(&error));
                assert_eq!(said, Err(format!("not a WireGuard key: {why}")), "{wrong}");
            }
        }
        assert!(matches!(PresharedKey::read(""), Err(Error::NotAKey { .. })));
    }

    /// Verifies: decision 0066 (a preshared key per pair of peers, fresh).
    /// Technique: property over fresh keys. Oracle: wg(8)'s `genpsk` -- 32
    /// random bytes in base64, a new one every time.
    #[test]
    fn a_made_preshared_key_is_32_fresh_bytes() {
        let one = PresharedKey::made().expect("randomness");
        let other = PresharedKey::made().expect("randomness");
        assert_eq!(decoded(one.text().expose_secret()).len(), 32);
        assert_ne!(one.text().expose_secret(), other.text().expose_secret());
    }

    /// Verifies: M4.62 by construction (a key is made by its kind alone,
    /// and a kind of another algorithm is refused). Technique: partition of
    /// the register's kinds by algorithm. Oracle: the register's algorithm
    /// of each.
    #[test]
    fn a_pair_is_made_of_an_x25519_kind_alone() {
        for kind in [
            KeyKind::WireGuardAccess,
            KeyKind::WireGuardLink,
            KeyKind::WireGuardPeer,
        ] {
            assert_eq!(Pair::made(kind).expect("made").public().len(), 44);
        }
        let refused = Pair::made(KeyKind::AccountSsh).expect_err("an Ed25519 kind");
        assert!(
            matches!(
                &refused,
                Error::Unmade(crate::random::Unmade::Kind {
                    kind: KeyKind::AccountSsh,
                    ..
                })
            ),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: CONTRIBUTING §6 (a failure says what failed and what the
    /// library said). Technique: example -- the library's refusal, which no
    /// machine with randomness and OpenSSL gives, mapped as each maker maps
    /// it. Oracle: the error's text.
    #[test]
    fn a_refusal_of_the_library_is_said_with_what_was_being_made() {
        let refused = unusable("randomness for a WireGuard key")(std::io::Error::other(
            "the generator is not seeded",
        ));
        assert_eq!(
            refused.to_string(),
            "randomness for a WireGuard key failed: the generator is not seeded"
        );
    }
}
