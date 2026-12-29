// SPDX-License-Identifier: Apache-2.0

//! The crate as its consumers see it -- atomos CA's server, the device's
//! renewing client, the edge's certificates -- through its public surface
//! alone: the standards' own examples read and written, a signature RFC
//! 7515 made read and held only over the input it was made for -- refused
//! once put into ACME's form, whose header changes the input --, and the
//! identifiers both ends name a certificate by. A request a foreign client
//! signs, read and verified, is roadmap M18.52's.

use atomos_acme::attestation::{self, AttestationObject, Quote, Statement};
use atomos_acme::jws::{Signatory, Unverified};
use atomos_acme::problem::{Kind, Problem};
use atomos_acme::renewal::{CertificateIdentifier, RenewalInformation};
use atomos_acme::resource::{Directory, Order};
use atomos_acme::status::OrderStatus;
use atomos_cryptography::base64::{decode_url, encode_url};
use atomos_cryptography::jose::{Jwk, Jws};
use atomos_cryptography::policy::SignatureScheme;

/// Verifies: REQ-ACME-2, REQ-ACME-4. Technique: partition. Oracle: specification.
#[test]
fn a_signature_of_rfc_7515_s_es256_key_holds_only_over_the_input_it_was_made_for() {
    // RFC 7515 appendix A.3: its key, and its signature over its signing
    // input, put into ACME's form -- the header extended to ACME's, which
    // changes the signing input, so the signature no longer holds; and
    // the appendix's own input, whose signature does.
    let key = Jwk::from_point(
        SignatureScheme::EcdsaP256Sha256,
        &decode_url("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").expect("x"),
        &decode_url("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").expect("y"),
    )
    .expect("the appendix's key");
    let header = atomos_json::json!({
        "alg": "ES256",
        "kid": "https://example.com/acme/acct/evOfKhNU60wg",
        "nonce": "oFvnlFP1wIhRlYS2jTaXbA",
        "url": "https://example.com/acme/new-order",
    });
    let jws = Jws {
        protected: encode_url(header.to_string().as_bytes()),
        payload: "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ".to_owned(),
        signature: "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q".to_owned(),
    };
    let request = Unverified::read(&atomos_json::to_vec(&jws).expect("JSON")).expect("read");
    assert_eq!(
        *request.signatory(),
        Signatory::Account(atomos_acme::resource::Url::new(
            "https://example.com/acme/acct/evOfKhNU60wg"
        ))
    );
    assert!(!request.verified_by(&key));
    assert!(key.verify(
        b"eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
        &decode_url(&jws.signature).expect("the signature"),
    ));
}

/// Verifies: REQ-ACME-9, REQ-ACME-11, REQ-ACME-20. Technique: partition. Oracle: specification.
#[test]
fn rfc_8555_s_objects_are_read_as_a_consumer_reads_them() {
    let directory: Directory = atomos_acme::json::read(
        "a directory",
        r#"{"newNonce": "https://example.com/acme/new-nonce",
            "newAccount": "https://example.com/acme/new-account",
            "newOrder": "https://example.com/acme/new-order",
            "revokeCert": "https://example.com/acme/revoke-cert",
            "keyChange": "https://example.com/acme/key-change"}"#,
    )
    .expect("RFC 8555 section 7.1.1's example");
    assert_eq!(directory.renewal_info, None);
    let order: Order = atomos_acme::json::read(
        "an order",
        r#"{"status": "pending", "expires": "2016-01-05T14:09:07.99Z",
            "identifiers": [{"type": "dns", "value": "www.example.org"}],
            "authorizations": ["https://example.com/acme/authz/PAniVnsZcis"],
            "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize"}"#,
    )
    .expect("RFC 8555 section 7.4's example");
    assert_eq!(order.status, OrderStatus::Pending);
    let problem = Problem::read(
        br#"{"type": "urn:ietf:params:acme:error:badNonce", "detail": "JWS has an invalid anti-replay nonce"}"#,
    )
    .expect("a problem");
    assert_eq!((problem.http_status(), problem.kind), (400, Kind::BadNonce));
}

/// Verifies: REQ-ACME-16, REQ-ACME-17. Technique: partition. Oracle: specification, relation.
#[test]
fn a_device_s_attestation_and_a_certificate_s_identifier_travel_between_the_ends() {
    let object = AttestationObject {
        statement: Statement {
            algorithm: -7,
            certificates: vec![vec![0x30, 0x00]],
            signature: vec![1; 64],
            certify_info: vec![0xff, 0x54, 0x43, 0x47],
            public_area: vec![0x00, 0x23],
            quote: Some(Quote {
                quoted: vec![0xff, 0x54, 0x43, 0x47],
                signature: vec![0x00, 0x18],
            }),
        },
        authenticator_data: None,
    };
    assert_eq!(attestation::read(&attestation::write(&object)), Ok(object));
    let identifier = CertificateIdentifier::read("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
        .expect("RFC 9773 section 4.1's example");
    assert_eq!(identifier.serial(), [0x00, 0x87, 0x65, 0x43, 0x21]);
    let information = RenewalInformation::read(
        br#"{"suggestedWindow": {"start": "2025-01-02T04:00:00Z", "end": "2025-01-03T04:00:00Z"}}"#,
    )
    .expect("RFC 9773 section 4.2's example");
    let window = information.suggested_window;
    let picked = window.pick(u64::MAX);
    assert!(picked >= window.start() && picked < window.end());
}
