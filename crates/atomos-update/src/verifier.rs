// SPDX-License-Identifier: Apache-2.0

//! Whose signatures a manifest carries, held to the administrators who may
//! sign one (decision 0067): the one place the scheme atomos signs with is
//! checked, so that a scheme changed -- a second signature required beside
//! the first -- is a [`Verifier`] more, and nothing the writer does around
//! it moves.
//!
//! A verifier is given the manifest's statement as raw bytes, held apart
//! from every signature after it by their mark alone
//! ([`atomos_vault::administrator::Schemed::separated`]), and the
//! administrators who may sign -- on a machine the image's, where the
//! project reads the publications it keeps its owners -- and answers the
//! administrator who signed, or why none did. It requires exactly its
//! scheme's set -- each signature it needs, none it does not -- so that a
//! manifest signed for another scheme is refused rather than read in part.
//!
//! What it answers is a [`Vouched`] statement: the raw bytes a signature
//! held over, and their signer. Only a verifier makes one, and the
//! manifest's reader ([`crate::manifest::read`]) reads nothing else -- so no
//! line of a manifest is parsed before a signature of the image's
//! administrators held over it, by construction (REQ-SIGN-215).

use atomos_vault::administrator::{Administrator, Day, Schemed, Separated};

use crate::judged::Refusal;
use crate::manifest::NAMESPACE;

/// A statement a signature held over: its raw bytes, and the administrator
/// whose key made the signature. Made by a [`Verifier`] alone, so that
/// whatever takes one reads only bytes an administrator signed.
#[derive(Debug, Clone, Copy)]
pub struct Vouched<'a> {
    /// The bytes signed.
    statement: &'a [u8],
    /// Who signed them.
    signer: &'a Administrator,
}

impl<'a> Vouched<'a> {
    /// The bytes signed, as they were handed: no line of them read yet.
    #[must_use]
    pub fn statement(&self) -> &'a [u8] {
        self.statement
    }

    /// The administrator whose key signed them.
    #[must_use]
    pub fn signer(&self) -> &'a Administrator {
        self.signer
    }
}

/// What holds a manifest's signatures to the administrators who may sign.
pub trait Verifier {
    /// The statement `separated` holds, vouched for by the administrator
    /// whose key made its signatures, whatever day: every signature the
    /// scheme requires and no other, each over the statement's raw bytes, by
    /// one administrator's key. What the project holds the publications it
    /// keeps to (`atomos publish`, `atomos approve`, `atomos brake show`),
    /// after their days: a signature that held does not stop holding.
    ///
    /// # Errors
    ///
    /// [`Refusal::Schemes`] for a set of signatures that is not this
    /// scheme's, [`Refusal::Tampered`] for one not over the statement or
    /// not for an update, [`Refusal::Signer`] for a key no administrator
    /// holds.
    fn authenticated<'a>(&'a self, separated: &Separated<'a>) -> Result<Vouched<'a>, Refusal>;

    /// The statement `separated` holds, vouched for, for an update:
    /// [`Verifier::authenticated`], by a key that signs `today` -- so that
    /// the writer reads no line an expired key signed. The writer's
    /// judgement holds the key to the day again
    /// ([`crate::judged::judged`]), whichever way the manifest it judges was
    /// vouched for.
    ///
    /// # Errors
    ///
    /// What [`Verifier::authenticated`] refuses, and [`Refusal::Signer`]
    /// for a key that does not sign `today`.
    fn signer<'a>(&'a self, separated: &Separated<'a>, today: Day) -> Result<Vouched<'a>, Refusal> {
        let vouched = self.authenticated(separated)?;
        vouched.signer.signs_on(today).map_err(Refusal::Signer)?;
        Ok(vouched)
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
    fn authenticated<'a>(&'a self, separated: &Separated<'a>) -> Result<Vouched<'a>, Refusal> {
        let [Schemed::Ed25519(signature)] = separated.signatures.as_slice() else {
            return Err(Refusal::Schemes {
                signed: schemes(&separated.signatures),
                required: "ed25519".to_owned(),
            });
        };
        signature
            .verify(NAMESPACE, separated.statement)
            .map_err(Refusal::Tampered)?;
        let signer = self
            .administrators
            .iter()
            .find(|administrator| &administrator.key == signature.signer())
            .ok_or_else(|| {
                Refusal::Signer(atomos_vault::administrator::Error::Signer {
                    fingerprint: signature.signer().fingerprint(),
                })
            })?;
        Ok(Vouched {
            statement: separated.statement,
            signer,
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
    use atomos_vault::administrator::{Administrator, PrivateKey, PublicKey, Separated};

    use super::{Ed25519, Verifier};
    use crate::judged::Refusal;
    use crate::manifest::{Held, Manifest, separated};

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
            version: "20261213t1200z".to_owned(),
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
        let written = manifest().signed(&key).expect("signed");
        let signed = separated(written.as_bytes()).expect("held apart");
        let today = "2026-12-13".parse().expect("a day");
        let vouched = verifier.signer(&signed, today).expect("nick's");
        assert_eq!(vouched.signer().name, "nick");
        // What it vouches for is the raw bytes signed, as handed.
        assert_eq!(vouched.statement(), statement.as_bytes());
        // None, or the one twice: not the scheme's set.
        let set = |signatures| Separated {
            statement: statement.as_bytes(),
            signatures,
        };
        let twice = vec![signed.signatures[0].clone(), signed.signatures[0].clone()];
        for (signatures, said) in [(Vec::new(), ""), (twice, "ed25519, ed25519")] {
            let refused = verifier
                .signer(&set(signatures), today)
                .expect_err("not the scheme's set");
            assert!(
                matches!(&refused, Refusal::Schemes { signed, .. } if signed == said),
                "{refused:?}"
            );
        }
        let refused = verifier
            .signer(&set(Vec::new()), today)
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
        let written = manifest().signed(&key).expect("signed");
        let signed = separated(written.as_bytes()).expect("held apart");
        // Past the key's days: no update is taken signed by it, and what it
        // signed is still its signature.
        let later = "2027-12-01".parse().expect("a day");
        let refused = verifier.signer(&signed, later).expect_err("expired");
        assert!(
            matches!(
                refused,
                Refusal::Signer(atomos_vault::administrator::Error::Expired { .. })
            ),
            "{refused:?}"
        );
        let authenticated = verifier
            .authenticated(&signed)
            .expect("nick's, whatever the day");
        assert_eq!(authenticated.signer().name, "nick");
        // Over other lines, or by nobody listed: never.
        let other = statement.replace("gw", "fw");
        let changed = Separated {
            statement: other.as_bytes(),
            signatures: signed.signatures.clone(),
        };
        assert!(matches!(
            verifier.authenticated(&changed),
            Err(Refusal::Tampered(_))
        ));
        let nobody = Ed25519 {
            administrators: &[],
        };
        assert!(matches!(
            nobody.authenticated(&signed),
            Err(Refusal::Signer(
                atomos_vault::administrator::Error::Signer { .. }
            ))
        ));
    }
}
