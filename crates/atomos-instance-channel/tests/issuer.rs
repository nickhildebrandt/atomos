// SPDX-License-Identifier: Apache-2.0

//! The issuer's Varlink interface against its description and RFC 4648:
//! each call naming the instance and carrying its request's every field in
//! base64, each reply read to its answer at every bound and refused past
//! it, a refusal of every reason, an error of another name, base64 written
//! another way, a parameter missing, of another type or one too many.

mod common;

use std::collections::BTreeSet;

use atomos_instance_channel::issuer::{
    self, DEFINITION, ENROL, INTERFACE, LONGEST, PROVE, REFUSED, SOCKET, Unanswered,
};
use atomos_instance_channel::{
    Answer, CERTIFICATE, CREDENTIAL, CREDENTIAL_SECRET, Challenge, ENCRYPTED_SECRET, Enrolment,
    Issued, LONGEST_CHAIN, NONCE, Octets, Reason, Refusal, Request, TPM_STRUCTURE,
};
use atomos_json::{Map, Value, json};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::message::{Message, Reply};
use proptest::prelude::{any, prop, prop_assert_eq, proptest};

use common::{enrolment, octets, proof};

/// `bytes` in base64 as RFC 4648 section 4 writes it, padded: the
/// specification's own table, written here apart from the crate's
/// encoding.
fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut written = String::new();
    for group in bytes.chunks(3) {
        let mut three = [0_u8; 3];
        three[..group.len()].copy_from_slice(group);
        let bits = u32::from_be_bytes([0, three[0], three[1], three[2]]);
        for at in 0..4 {
            if at <= group.len() {
                let index = usize::try_from((bits >> (18 - 6 * at)) & 0x3f).expect("six bits");
                written.push(char::from(TABLE[index]));
            } else {
                written.push('=');
            }
        }
    }
    written
}

/// The parameters `value` writes, an object.
fn parameters(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(parameters) => parameters,
        other => panic!("not an object: {other}"),
    }
}

/// The reply to an enrolment, its fields of the lengths given.
fn challenge_reply(credential: usize, secret: usize, nonces: (usize, usize)) -> Reply {
    Reply::new(parameters(json!({
        "credential": base64(&vec![0xc1; credential]),
        "encrypted_secret": base64(&vec![0xe5; secret]),
        "certification_nonce": base64(&vec![0x01; nonces.0]),
        "quote_nonce": base64(&vec![0x02; nonces.1]),
    })))
}

/// The reply to a proof: `count` certificates of `length` bytes.
fn issued_reply(count: usize, length: usize) -> Reply {
    let chain: Vec<Value> = (0..count)
        .map(|at| Value::from(base64(&vec![u8::try_from(at).expect("few"); length])))
        .collect();
    Reply::new(parameters(json!({ "certificates": chain })))
}

/// The names of the parameters `method` takes, as its description declares
/// them, `instance` among them.
fn declared(method: &str) -> BTreeSet<String> {
    let description = DEFINITION.description();
    let start = description
        .find(&format!("method {method}("))
        .expect("the method declared");
    let inputs = &description[start..];
    let inputs = &inputs[inputs.find('(').expect("open") + 1..inputs.find(')').expect("closed")];
    inputs
        .split(',')
        .map(|parameter| {
            parameter
                .split(':')
                .next()
                .expect("a name")
                .trim()
                .to_owned()
        })
        .collect()
}

/// The reasons the description's `Reason` declares, in order.
fn declared_reasons() -> Vec<String> {
    let description = DEFINITION.description();
    let start = description
        .find("type Reason (")
        .expect("the type declared");
    let words = &description[start + "type Reason (".len()..];
    words[..words.find(')').expect("closed")]
        .split(',')
        .map(|word| word.trim().to_owned())
        .collect()
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// The interface's names and its socket, as decision 0319 names them.
#[test]
fn the_interface_is_atomos_s_own_and_listens_in_the_issuer_s_runtime_directory() {
    assert_eq!(INTERFACE, "de.ts13.atomos.InstanceIssuer");
    assert_eq!(SOCKET, "/run/atomos-issuer/de.ts13.atomos.InstanceIssuer");
    assert_eq!(ENROL, "de.ts13.atomos.InstanceIssuer.Enrol");
    assert_eq!(PROVE, "de.ts13.atomos.InstanceIssuer.Prove");
    assert_eq!(REFUSED, "de.ts13.atomos.InstanceIssuer.Refused");
    assert!(
        DEFINITION
            .description()
            .contains("\ninterface de.ts13.atomos.InstanceIssuer\n")
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition, boundary. Oracle:
/// specification. Each call names the instance by its context ID, at the
/// least and the most an instance has, and carries every field of its
/// request in base64 -- the parameters its method declares, and no other.
#[test]
fn each_call_names_the_instance_and_carries_every_field_in_base64_as_declared() {
    for cid in [3, u32::MAX - 1] {
        let call = issuer::call(cid, &enrolment(1));
        assert_eq!(call.method, ENROL);
        assert_eq!(
            Value::Object(call.parameters.clone()),
            json!({
                "instance": cid,
                "endorsement_certificate": "4Q==",
                "attestation_key": "oQ==",
            })
        );
        assert_eq!(
            call.parameters.keys().cloned().collect::<BTreeSet<_>>(),
            declared("Enrol")
        );
        assert!(!call.oneway && !call.more && !call.upgrade);
        // What the listener writes is the call as Varlink reads it.
        match atomos_varlink::message::read(&call.json()) {
            Ok(Message::Call(read)) => assert_eq!(read, call),
            other => panic!("not the call: {other:?}"),
        }
    }
    let call = issuer::call(7, &proof(TPM_STRUCTURE));
    assert_eq!(call.method, PROVE);
    assert_eq!(
        call.parameters.keys().cloned().collect::<BTreeSet<_>>(),
        declared("Prove")
    );
    assert_eq!(call.parameters["instance"], json!(7));
    for (parameter, bytes) in [
        ("credential_secret", vec![0x5e; CREDENTIAL_SECRET]),
        ("instance_key", vec![0x1c; TPM_STRUCTURE]),
        ("certification", vec![0xce; TPM_STRUCTURE]),
        ("certification_signature", vec![0xc5; TPM_STRUCTURE]),
        ("quote", vec![0x90; TPM_STRUCTURE]),
        ("quote_signature", vec![0x95; TPM_STRUCTURE]),
    ] {
        assert_eq!(
            call.parameters[parameter],
            json!(base64(&bytes)),
            "{parameter}"
        );
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
/// A challenge's every field is read at one byte and at its bound, and
/// refused empty or past it; a nonce of other than its length is refused.
#[test]
fn a_challenge_is_read_at_each_field_s_bounds_and_refused_past_them() {
    for (credential, secret) in [(1, 1), (CREDENTIAL, ENCRYPTED_SECRET)] {
        assert_eq!(
            issuer::answer(
                &enrolment(1),
                &challenge_reply(credential, secret, (NONCE, NONCE))
            ),
            Ok(Answer::Challenge(Challenge {
                credential: octets(credential, 0xc1),
                encrypted_secret: octets(secret, 0xe5),
                certification_nonce: [0x01; NONCE],
                quote_nonce: [0x02; NONCE],
            }))
        );
    }
    for (credential, secret, parameter, length, longest) in [
        (0, 1, "credential", 0, CREDENTIAL),
        (CREDENTIAL + 1, 1, "credential", CREDENTIAL + 1, CREDENTIAL),
        (1, 0, "encrypted_secret", 0, ENCRYPTED_SECRET),
        (
            1,
            ENCRYPTED_SECRET + 1,
            "encrypted_secret",
            ENCRYPTED_SECRET + 1,
            ENCRYPTED_SECRET,
        ),
    ] {
        assert_eq!(
            issuer::answer(
                &enrolment(1),
                &challenge_reply(credential, secret, (NONCE, NONCE))
            ),
            Err(Unanswered::Bounds {
                parameter,
                length,
                longest
            })
        );
    }
    for (nonces, parameter, length) in [
        ((NONCE - 1, NONCE), "certification_nonce", NONCE - 1),
        ((NONCE + 1, NONCE), "certification_nonce", NONCE + 1),
        ((NONCE, NONCE - 1), "quote_nonce", NONCE - 1),
        ((NONCE, 0), "quote_nonce", 0),
    ] {
        assert_eq!(
            issuer::answer(&enrolment(1), &challenge_reply(1, 1, nonces)),
            Err(Unanswered::Nonce { parameter, length })
        );
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: boundary. Oracle: specification.
/// Certificates are read from one to the chain's bound, each to its own,
/// and refused none, past the chain's bound or one past its own; the
/// longest reply fits the bound the listener reads replies to.
#[test]
fn certificates_are_read_from_one_to_the_chain_s_bound_and_refused_past_it() {
    for (count, length) in [(1, 1), (LONGEST_CHAIN, CERTIFICATE)] {
        let read = issuer::answer(&proof(1), &issued_reply(count, length));
        let chain = (0..count)
            .map(|at| octets(length, u8::try_from(at).expect("few")))
            .collect();
        assert_eq!(
            read,
            Ok(Answer::Issued(Issued::new(chain).expect("within")))
        );
    }
    for count in [0, LONGEST_CHAIN + 1] {
        assert_eq!(
            issuer::answer(&proof(1), &issued_reply(count, 1)),
            Err(Unanswered::Count { count })
        );
    }
    for length in [0, CERTIFICATE + 1] {
        assert_eq!(
            issuer::answer(&proof(1), &issued_reply(1, length)),
            Err(Unanswered::Bounds {
                parameter: "certificates",
                length,
                longest: CERTIFICATE
            })
        );
    }
    let longest = issued_reply(LONGEST_CHAIN, CERTIFICATE).json();
    assert!(longest.len() <= LONGEST, "{} bytes", longest.len());
    for certificates in [json!("4Q=="), json!([1]), json!(null)] {
        let reply = Reply::new(parameters(json!({ "certificates": certificates })));
        assert_eq!(
            issuer::answer(&proof(1), &reply),
            Err(Unanswered::Parameter {
                parameter: "certificates".to_owned()
            })
        );
    }
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// A refusal of every reason the description declares is read to it,
/// whatever was asked; a reason it does not declare, a reason of another
/// type and an error of another name are not answers.
#[test]
fn a_refusal_of_every_declared_reason_is_read_and_any_other_error_is_not_an_answer() {
    assert_eq!(
        Reason::ALL.map(Reason::word).to_vec(),
        declared_reasons(),
        "the reasons, in the description's order"
    );
    for reason in Reason::ALL {
        assert_eq!(Reason::of_word(reason.word()), Some(reason));
        let reply = Reply::failed(REFUSED, parameters(json!({ "reason": reason.word() })));
        for asked in [enrolment(1), proof(1)] {
            assert_eq!(
                issuer::answer(&asked, &reply),
                Ok(Answer::Refusal(Refusal { reason }))
            );
        }
    }
    for word in ["Malformed", "unknown", ""] {
        assert_eq!(Reason::of_word(word), None);
        let reply = Reply::failed(REFUSED, parameters(json!({ "reason": word })));
        assert_eq!(
            issuer::answer(&enrolment(1), &reply),
            Err(Unanswered::Reason {
                reason: word.to_owned()
            })
        );
    }
    for parameters in [json!({ "reason": 1 }), json!({})] {
        let reply = Reply::failed(REFUSED, self::parameters(parameters));
        assert_eq!(
            issuer::answer(&enrolment(1), &reply),
            Err(Unanswered::Parameter {
                parameter: "reason".to_owned()
            })
        );
    }
    let reply = Reply::failed(
        "org.varlink.service.MethodNotFound",
        parameters(json!({ "method": ENROL })),
    );
    assert_eq!(
        issuer::answer(&enrolment(1), &reply),
        Err(Unanswered::Failed {
            error: "org.varlink.service.MethodNotFound".to_owned()
        })
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// Base64 the interface does not write -- unpadded, padded bits set, a
/// line's end, the URL's alphabet, no base64 at all -- a parameter missing,
/// of another type, or one the method does not answer: none is an answer.
#[test]
fn bytes_written_another_way_and_parameters_not_the_method_s_are_not_answers() {
    let with = |parameter: &str, value: Value| {
        let mut reply = challenge_reply(1, 1, (NONCE, NONCE));
        reply.parameters.insert(parameter.to_owned(), value);
        reply
    };
    let not_the_method_s = |parameter: &str| {
        Err(Unanswered::Parameter {
            parameter: parameter.to_owned(),
        })
    };
    // The base64 RFC 4648 writes for 0xc1, and the ways it does not.
    assert_eq!(base64(&[0xc1]), "wQ==");
    assert!(issuer::answer(&enrolment(1), &with("credential", json!("wQ=="))).is_ok());
    for written in ["wQ", "wR==", "wQ==\n", " wQ==", "w_==", "!!!!", "wQ==wQ=="] {
        assert_eq!(
            issuer::answer(&enrolment(1), &with("credential", json!(written))),
            not_the_method_s("credential"),
            "{written:?}"
        );
    }
    assert_eq!(
        issuer::answer(&enrolment(1), &with("credential", json!(193))),
        not_the_method_s("credential")
    );
    let mut missing = challenge_reply(1, 1, (NONCE, NONCE));
    missing.parameters.remove("quote_nonce");
    assert_eq!(
        issuer::answer(&enrolment(1), &missing),
        not_the_method_s("quote_nonce")
    );
    assert_eq!(
        issuer::answer(&enrolment(1), &with("certificates", json!([]))),
        not_the_method_s("certificates")
    );
    let mut more = issued_reply(1, 1);
    more.parameters.insert("instance".to_owned(), json!(3));
    assert_eq!(
        issuer::answer(&proof(1), &more),
        not_the_method_s("instance")
    );
    let refused = Reply::failed(
        REFUSED,
        parameters(json!({ "reason": "quote", "detail": "" })),
    );
    assert_eq!(
        issuer::answer(&proof(1), &refused),
        not_the_method_s("detail")
    );
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: specification.
/// Each way a reply is no answer says which.
#[test]
fn each_way_a_reply_is_no_answer_says_which() {
    for (unanswered, said) in [
        (
            Unanswered::Failed {
                error: "x.Y".to_owned(),
            },
            "the issuer failed the call with x.Y",
        ),
        (
            Unanswered::Parameter {
                parameter: "quote".to_owned(),
            },
            "the reply's quote is not the method's",
        ),
        (
            Unanswered::Bounds {
                parameter: "credential",
                length: 133,
                longest: 132,
            },
            "the reply's credential is 133 bytes, outside 1 to 132",
        ),
        (
            Unanswered::Nonce {
                parameter: "quote_nonce",
                length: 31,
            },
            "the reply's quote_nonce is 31 bytes, not 32",
        ),
        (
            Unanswered::Count { count: 5 },
            "the reply carries 5 certificates, outside 1 to 4",
        ),
        (
            Unanswered::Reason {
                reason: "other".to_owned(),
            },
            "no refusal is of reason other",
        ),
    ] {
        assert_eq!(unanswered.to_string(), said);
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-IDENTITY-310. Technique: property. Oracle: relation.
    /// Any request's call carries its every byte: what the call writes,
    /// read back as RFC 4648 writes it, is the request's fields.
    #[test]
    fn any_request_s_call_carries_its_every_byte(
        cid in 3_u32..u32::MAX,
        certificate in prop::collection::vec(any::<u8>(), 1..=CERTIFICATE),
        key in prop::collection::vec(any::<u8>(), 1..=TPM_STRUCTURE),
    ) {
        let request = Request::Enrolment(Enrolment {
            endorsement_certificate: Octets::new(certificate.clone()).expect("within"),
            attestation_key: Octets::new(key.clone()).expect("within"),
        });
        let call = issuer::call(cid, &request);
        prop_assert_eq!(&call.parameters["instance"], &json!(cid));
        prop_assert_eq!(&call.parameters["endorsement_certificate"], &json!(base64(&certificate)));
        prop_assert_eq!(&call.parameters["attestation_key"], &json!(base64(&key)));
    }

    /// Verifies: REQ-IDENTITY-310. Technique: property. Oracle: relation.
    /// Any challenge the issuer writes as the description declares is the
    /// one the instance is handed.
    #[test]
    fn any_challenge_written_as_declared_is_read_to_itself(
        credential in prop::collection::vec(any::<u8>(), 1..=CREDENTIAL),
        secret in prop::collection::vec(any::<u8>(), 1..=ENCRYPTED_SECRET),
        nonces in any::<([u8; NONCE], [u8; NONCE])>(),
    ) {
        let reply = Reply::new(parameters(json!({
            "credential": base64(&credential),
            "encrypted_secret": base64(&secret),
            "certification_nonce": base64(&nonces.0),
            "quote_nonce": base64(&nonces.1),
        })));
        prop_assert_eq!(
            issuer::answer(&enrolment(1), &reply),
            Ok(Answer::Challenge(Challenge {
                credential: Octets::new(credential).expect("within"),
                encrypted_secret: Octets::new(secret).expect("within"),
                certification_nonce: nonces.0,
                quote_nonce: nonces.1,
            }))
        );
    }
}

/// The image's `varlinkctl` -- Debian's, pinned (decision 0077) -- with
/// `arguments`: whether it succeeded, and what it said.
fn varlinkctl(arguments: &[&str]) -> (bool, String) {
    let pinned = atomos_testkit_oracles::oracle::words("varlinkctl");
    let output = Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(arguments)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

/// Verifies: REQ-IDENTITY-310. Technique: partition. Oracle: reference
/// implementation. The description is valid Varlink as systemd reads it.
#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_finds_the_interface_s_description_valid() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data/de.ts13.atomos.InstanceIssuer.varlink");
    let (valid, said) = varlinkctl(&["validate-idl", path.to_str().expect("a path")]);
    assert!(valid, "{said}");
}
