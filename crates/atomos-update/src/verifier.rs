// SPDX-License-Identifier: Apache-2.0

//! Whose signatures a manifest carries, held to the administrators who may
//! sign one (decision 0067): the one place the scheme atomos signs with is
//! checked, so that a scheme changed -- a second signature required beside
//! the first -- is a [`Verifier`] more, and nothing the writer does around
//! it moves.
//!
//! A verifier is given the manifest's statement and every signature after
//! it, and answers the administrator who signed, or why none did. It
//! requires exactly its scheme's set -- each signature it needs, none it
//! does not -- so that a manifest signed for another scheme is refused
//! rather than read in part.

use atomos_vault::administrator::{Administrator, Day, Schemed};

use crate::judged::Refusal;
use crate::manifest::NAMESPACE;

/// What holds a manifest's signatures to the administrators who may sign.
pub trait Verifier {
    /// The administrator whose key made `signatures` over `statement`,
    /// whatever day: every signature the scheme requires and no other, each
    /// over `statement`, by one administrator's key. What proves the
    /// version a UKI on the ESP is, long after the writer took it
    /// ([`crate::proof`]): a signature that held does not stop holding.
    ///
    /// # Errors
    ///
    /// [`Refusal::Schemes`] for a set of signatures that is not this
    /// scheme's, [`Refusal::Tampered`] for one not over `statement` or not
    /// for an update, [`Refusal::Signer`] for a key no administrator holds.
    fn authenticated(
        &self,
        statement: &[u8],
        signatures: &[Schemed],
    ) -> Result<&Administrator, Refusal>;

    /// The administrator whose key made `signatures` over `statement`, for
    /// an update: [`Verifier::authenticated`], by a key that signs `today`.
    ///
    /// # Errors
    ///
    /// What [`Verifier::authenticated`] refuses, and [`Refusal::Signer`]
    /// for a key that does not sign `today`.
    fn signer(
        &self,
        statement: &[u8],
        signatures: &[Schemed],
        today: Day,
    ) -> Result<&Administrator, Refusal> {
        let administrator = self.authenticated(statement, signatures)?;
        administrator.signs_on(today).map_err(Refusal::Signer)?;
        Ok(administrator)
    }
}

/// One Ed25519 signature, OpenSSH's, by the key of one of the
/// administrators the image lists: what atomos signs with today.
#[derive(Debug, Clone, Copy)]
pub struct Ed25519<'a> {
    /// Who may sign.
    pub administrators: &'a [Administrator],
}

impl Verifier for Ed25519<'_> {
    fn authenticated(
        &self,
        statement: &[u8],
        signatures: &[Schemed],
    ) -> Result<&Administrator, Refusal> {
        let [Schemed::Ed25519(signature)] = signatures else {
            return Err(Refusal::Schemes {
                signed: schemes(signatures),
                required: "ed25519".to_owned(),
            });
        };
        signature
            .verify(NAMESPACE, statement)
            .map_err(Refusal::Tampered)?;
        self.administrators
            .iter()
            .find(|administrator| &administrator.key == signature.signer())
            .ok_or_else(|| {
                Refusal::Signer(atomos_vault::administrator::Error::Signer {
                    fingerprint: signature.signer().fingerprint(),
                })
            })
    }
}

/// The schemes of `signatures`, in their order, as a refusal says them.
fn schemes(signatures: &[Schemed]) -> String {
    let named: Vec<&str> = signatures.iter().map(Schemed::scheme).collect();
    named.join(", ")
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey, PublicKey};

    use super::{Ed25519, Verifier};
    use crate::judged::Refusal;
    use crate::manifest::{Held, Manifest, read};

    /// The key of the administrator every manifest here declares.
    const DECLARED: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJmPa8WJJ4fQ5STTIVImBqZ1dBE7k/Gdqh8Vfvwc4PW";

    fn manifest() -> Manifest {
        let held = Held {
            bytes: 4096,
            sha256: [7; 32],
        };
        Manifest {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213T1200Z".to_owned(),
            requires: None,
            root_hash: [9; 32],
            system: held,
            verity: held,
            uki: held,
            requirements: atomos_hardware::requirements::Requirements::default(),
            expires: "2027-01-12".parse().expect("a day"),
            declared: crate::manifest::Declared::administrators(vec![Administrator {
                name: "nick".to_owned(),
                key: PublicKey::read(DECLARED).expect("a key"),
                created: "2026-12-01".parse().expect("a day"),
                expires: "2027-12-01".parse().expect("a day"),
            }]),
            purpose: crate::manifest::Purpose::Update,
        }
    }

    /// Verifies: REQ-SIGN-91, REQ-SIGN-90. Technique: partition. Oracle: specification.
    #[test]
    fn ed25519_requires_its_one_signature_and_no_other() {
        let key = PrivateKey::generate().expect("a key");
        let administrators = [Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }];
        let verifier = Ed25519 {
            administrators: &administrators,
        };
        let statement = manifest().statement();
        let signed = read(manifest().signed(&key).expect("signed").as_bytes()).expect("read");
        let today = "2026-12-13".parse().expect("a day");
        let administrator = verifier
            .signer(statement.as_bytes(), &signed.signatures, today)
            .expect("nick's");
        assert_eq!(administrator.name, "nick");
        // None, or the one twice: not the scheme's set.
        let twice = [signed.signatures[0].clone(), signed.signatures[0].clone()];
        for (signatures, said) in [(&[][..], ""), (&twice[..], "ed25519, ed25519")] {
            let refused = verifier
                .signer(statement.as_bytes(), signatures, today)
                .expect_err("not the scheme's set");
            assert!(
                matches!(&refused, Refusal::Schemes { signed, .. } if signed == said),
                "{refused:?}"
            );
        }
        let refused = verifier
            .signer(statement.as_bytes(), &[], today)
            .expect_err("unsigned");
        assert_eq!(
            refused.to_string(),
            "the manifest is signed as \"\", and an update is taken signed as \"ed25519\": \
             nothing is written"
        );
    }

    /// Verifies: REQ-SIGN-90. Technique: partition, boundary. Oracle: specification.
    #[test]
    fn a_signature_holds_after_its_key_s_days_and_signs_for_an_update_within_them() {
        let key = PrivateKey::generate().expect("a key");
        let administrators = [Administrator {
            name: "nick".to_owned(),
            key: key.public().expect("public"),
            created: "2026-12-01".parse().expect("a day"),
            expires: "2027-12-01".parse().expect("a day"),
        }];
        let verifier = Ed25519 {
            administrators: &administrators,
        };
        let statement = manifest().statement();
        let signed = read(manifest().signed(&key).expect("signed").as_bytes()).expect("read");
        // Past the key's days: no update is taken signed by it, and what it
        // signed is still its signature.
        let later = "2027-12-01".parse().expect("a day");
        let refused = verifier
            .signer(statement.as_bytes(), &signed.signatures, later)
            .expect_err("expired");
        assert!(
            matches!(
                refused,
                Refusal::Signer(atomos_vault::administrator::Error::Expired { .. })
            ),
            "{refused:?}"
        );
        let authenticated = verifier
            .authenticated(statement.as_bytes(), &signed.signatures)
            .expect("nick's, whatever the day");
        assert_eq!(authenticated.name, "nick");
        // Over other lines, or by nobody listed: never.
        let other = statement.replace("gw", "fw");
        assert!(matches!(
            verifier.authenticated(other.as_bytes(), &signed.signatures),
            Err(Refusal::Tampered(_))
        ));
        let nobody = Ed25519 {
            administrators: &[],
        };
        assert!(matches!(
            nobody.authenticated(statement.as_bytes(), &signed.signatures),
            Err(Refusal::Signer(
                atomos_vault::administrator::Error::Signer { .. }
            ))
        ));
    }
}
