// SPDX-License-Identifier: Apache-2.0

//! The certificate an administrator's key issues for one connection of
//! `atomos publish` to a machine's receiver (decision 0098): the
//! administrator's key signs it here, in this process, and never leaves it.
//! What the certificate says and how a machine judges it is
//! [`atomos_cryptography::tls::admission`]'s; this hands it the key.

use atomos_cryptography::tls::admission::{self, Asked, Credential};

use super::Error;
use super::key::PrivateKey;

/// A certificate for `asked`, over a key of the moment, issued by
/// `authority`.
///
/// # Errors
///
/// [`Error::Unusable`] where the authority's key cannot be read for it, or
/// the certificate cannot be issued.
pub fn issued(authority: &PrivateKey, asked: &Asked<'_>) -> Result<Credential, Error> {
    let seed = authority.seed()?;
    admission::issued(&seed, asked).map_err(|why| Error::Unusable {
        what: atomos_error::said(&why),
    })
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::admission::{Admitted, Asked, judged};

    use super::issued;
    use crate::administrator::PrivateKey;

    /// Verifies: REQ-SIGN-119, REQ-SIGN-120. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_admitting_the_administrator_takes_what_their_key_issued_and_no_other() {
        let authority = PrivateKey::generate().expect("a key");
        let asked = Asked {
            administrator: "nick",
            principal: "update:gw",
            from: 1_765_000_000,
            until: 1_765_000_600,
        };
        let shown = issued(&authority, &asked)
            .expect("issued")
            .certificate()
            .expect("encoded");
        let admitting = |key: &PrivateKey| {
            vec![Admitted {
                name: "nick".to_owned(),
                key: *key.public().expect("its public half").raw(),
                until: 1_800_000_000,
            }]
        };
        let principals = ["update:gw".to_owned()];
        assert_eq!(
            judged(&shown, &admitting(&authority), &principals, 1_765_000_100)
                .expect("admitted")
                .administrator,
            "nick"
        );
        let stranger = PrivateKey::generate().expect("a key");
        assert!(judged(&shown, &admitting(&stranger), &principals, 1_765_000_100).is_err());
        // A time no certificate can say is refused as the key's failures
        // are.
        let unissued = issued(
            &authority,
            &Asked {
                until: i64::MAX,
                ..asked
            },
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&unissued)
                .contains("the connection's certificate could not be issued"),
            "{}",
            atomos_error::said(&unissued)
        );
    }
}
