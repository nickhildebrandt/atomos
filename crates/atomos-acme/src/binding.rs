// SPDX-License-Identifier: Apache-2.0

//! External Account Binding (RFC 8555 section 7.3.4): an account bound, as
//! it is made, to an account its holder has outside ACME, by a JWS over the
//! account key, its MAC by a key the CA gave that holder.
//!
//! Its one use in atomos is an external client (roadmap M18.14): an ACME
//! client on a Linux machine atomos does not build, lego for one, which
//! signs its account with an elliptic key and binds it with the key of the
//! external account an administrator's act creates. It is never how a device
//! is admitted: the owner dropped codes, single-use tokens and grant files
//! for that (Q-484, 2026-12-16), and a device proves itself by its TPM
//! (`device-attest-01`, [`crate::attestation`]).
//!
//! So atomos verifies a binding and makes none: `bind` is the tests' and
//! the `harness` feature's alone, the external client's its own.
//!
//! The MAC is HMAC-SHA-256, `HS256` (RFC 7518 section 3.2): the policy's
//! one MAC ([`atomos_cryptography::policy::MAC`]), which every ACME client
//! that binds an account offers.

use atomos_cryptography::base64::decode_url;
use atomos_cryptography::mac;
use atomos_error::said;
use serde::{Deserialize, Serialize};

use crate::json;
use crate::jws::Jws;
use crate::key::Jwk;
use crate::problem::{Kind, Problem};
use crate::resource::Url;

/// The binding's algorithm, as its header names it.
const ALGORITHM: &str = "HS256";

/// The binding's protected header (RFC 8555 section 7.3.4): the algorithm,
/// the key's identifier and the URL of `newAccount`, and no nonce.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    url: String,
}

/// The binding of `account`, the account key, to the account outside ACME
/// whose MAC key `key` is and whose identifier is `identifier`, for the
/// `newAccount` request sent to `url`.
///
/// # Errors
///
/// [`mac::Refused`], where OpenSSL would not MAC.
#[cfg(any(test, feature = "harness"))]
pub fn bind(
    identifier: &str,
    key: &mac::Key,
    account: &Jwk,
    url: &Url,
) -> Result<Jws, mac::Refused> {
    let header = Header {
        alg: ALGORITHM.to_owned(),
        kid: identifier.to_owned(),
        url: url.as_str().to_owned(),
    };
    let mut jws = Jws {
        protected: atomos_cryptography::base64::encode_url(&json::write(&header)),
        payload: atomos_cryptography::base64::encode_url(&json::write(account)),
        signature: String::new(),
    };
    let tag: [u8; mac::LENGTH] = key.sign(&jws.signing_input())?;
    jws.signature = atomos_cryptography::base64::encode_url(&tag);
    Ok(jws)
}

/// The identifier of the account outside ACME that `binding` binds
/// `account` to, for the `newAccount` request sent to `url`, where `keys`
/// knows the MAC key of the identifier it names and the MAC holds.
///
/// # Errors
///
/// A [`Problem`]: `malformed` for a binding of another form, another
/// algorithm, a nonce in its header, another URL or another key than the
/// account's; `unauthorized` for an identifier `keys` does not know or a
/// MAC that does not hold.
pub fn verify<'a>(
    binding: &Jws,
    account: &Jwk,
    url: &Url,
    keys: impl Fn(&str) -> Option<&'a mac::Key>,
) -> Result<String, Problem> {
    let malformed = |detail: &str| {
        Problem::new(
            Kind::Malformed,
            format!("the external account binding {detail}"),
        )
    };
    let header = decode_url(&binding.protected)
        .map_err(|_| malformed("has a header that is not base64url"))?;
    let header: Header = json::read_bytes("a binding's header", &header).map_err(|refused| {
        malformed(&format!(
            "has no header of RFC 8555 section 7.3.4: {}",
            said(&refused)
        ))
    })?;
    // Said without the algorithm read, as every refusal of what a client
    // sent (C-SECRET-1).
    if header.alg != ALGORITHM {
        return Err(malformed("is MACed with another algorithm than HS256"));
    }
    if header.url != url.as_str() {
        return Err(malformed("names another URL than the request's"));
    }
    let bound = decode_url(&binding.payload)
        .ok()
        .and_then(|payload| json::read_bytes::<Jwk>("a binding's key", &payload).ok());
    if bound.as_ref() != Some(account) {
        return Err(malformed("binds another key than the account's"));
    }
    let key = keys(&header.kid).ok_or_else(|| {
        Problem::new(
            Kind::Unauthorized,
            "the external account binding names no account the CA knows",
        )
    })?;
    let holds = decode_url(&binding.signature)
        .ok()
        .and_then(|tag| {
            key.verify::<{ mac::LENGTH }>(&binding.signing_input(), &tag)
                .ok()
        })
        .unwrap_or(false);
    if holds {
        Ok(header.kid)
    } else {
        Err(Problem::new(
            Kind::Unauthorized,
            "the external account binding's MAC does not hold",
        ))
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::base64::encode_url;
    use atomos_cryptography::mac;

    use super::{bind, verify};
    use crate::harness::Software;
    use crate::jws::Jws;
    use crate::jws::Signer as _;
    use crate::problem::Kind;
    use crate::resource::Url;

    fn key(byte: u8) -> mac::Key {
        mac::Key::new(&atomos_secret::SecretBox::new(Box::new([byte; 32]))).expect("a key")
    }

    fn url() -> Url {
        Url::new("https://ca.example/acme/new-account")
    }

    /// Verifies: REQ-ACME-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_binding_made_for_an_account_verifies_for_it_alone() {
        let account = Software::new().expect("a key");
        let secret = key(1);
        let binding = bind("cluster-a", &secret, account.key(), &url()).expect("bound");
        let header: atomos_json::Value = atomos_json::from_slice(
            &atomos_cryptography::base64::decode_url(&binding.protected).expect("b64u"),
        )
        .expect("JSON");
        assert_eq!(
            header,
            atomos_json::json!({"alg": "HS256", "kid": "cluster-a", "url": url().as_str()})
        );
        let known = |kid: &str| (kid == "cluster-a").then_some(&secret);
        assert_eq!(
            verify(&binding, account.key(), &url(), known),
            Ok("cluster-a".to_owned())
        );
        let other = Software::new().expect("a key");
        let refused = verify(&binding, other.key(), &url(), known).expect_err("another key");
        assert_eq!(
            (refused.kind, refused.detail.as_str()),
            (
                Kind::Malformed,
                "the external account binding binds another key than the account's"
            )
        );
        let refused = verify(
            &binding,
            account.key(),
            &Url::new("https://ca.example/acme/elsewhere"),
            known,
        )
        .expect_err("another URL");
        assert_eq!(
            refused.detail,
            "the external account binding names another URL than the request's"
        );
        let unknown = verify(&binding, account.key(), &url(), |_| None).expect_err("unknown");
        assert_eq!(unknown.kind, Kind::Unauthorized);
        let wrong = key(2);
        let refused = verify(&binding, account.key(), &url(), |_| Some(&wrong)).expect_err("MAC");
        assert_eq!(
            (refused.kind, refused.detail.as_str()),
            (
                Kind::Unauthorized,
                "the external account binding's MAC does not hold"
            )
        );
    }

    /// Verifies: REQ-ACME-18. Technique: partition. Oracle: specification.
    #[test]
    fn a_binding_of_another_form_is_malformed() {
        let account = Software::new().expect("a key");
        let secret = key(1);
        let bound = bind("k", &secret, account.key(), &url()).expect("bound");
        let header = |text: &str| Jws {
            protected: encode_url(text.as_bytes()),
            ..bound.clone()
        };
        let url_text = url();
        for (binding, detail) in [
            (
                Jws {
                    protected: "=".to_owned(),
                    ..bound.clone()
                },
                "the external account binding has a header that is not base64url",
            ),
            (
                header(&format!(
                    r#"{{"alg":"HS512","kid":"k","url":"{url_text}"}}"#
                )),
                "the external account binding is MACed with another algorithm than HS256",
            ),
            (
                Jws {
                    payload: "e30".to_owned(),
                    ..bound.clone()
                },
                "the external account binding binds another key than the account's",
            ),
        ] {
            let refused =
                verify(&binding, account.key(), &url(), |_| Some(&secret)).expect_err("refused");
            assert_eq!(
                (refused.kind, refused.detail.as_str()),
                (Kind::Malformed, detail)
            );
        }
        let with_nonce = header(&format!(
            r#"{{"alg":"HS256","kid":"k","nonce":"AAAA","url":"{url_text}"}}"#
        ));
        let refused =
            verify(&with_nonce, account.key(), &url(), |_| Some(&secret)).expect_err("a nonce");
        assert!(refused.detail.starts_with("the external account binding has no header of RFC 8555 section 7.3.4: a binding's header, at line 1, column "), "{}", refused.detail);
        let unmaced = Jws {
            signature: "!".to_owned(),
            ..bound
        };
        assert_eq!(
            verify(&unmaced, account.key(), &url(), |_| Some(&secret))
                .map_err(|problem| problem.kind),
            Err(Kind::Unauthorized)
        );
    }
}
