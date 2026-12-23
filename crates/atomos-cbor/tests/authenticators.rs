// SPDX-License-Identifier: Apache-2.0

//! What authenticators write, from the specifications' own examples:
//! WebAuthn Level 3's attestation objects of every format (section 16),
//! with the credential's public key read out of the authenticator data
//! as the first item of what follows it; CTAP's complete encodings of
//! `authenticatorMakeCredential` and `authenticatorGetAssertion` (CTAP 2.0
//! section 6.1, which CTAP 2.1 keeps in diagnostic notation alone); and
//! CTAP 2.1's sample of the response a U2F registration maps to (section
//! 10.2), written in CTAP2's canonical form byte for byte as its rules give
//! it.

mod common;

use atomos_cbor::{Admission, Form, Value, read, read_first, write};

use common::{array, bytes, integer, map, text};

/// What a relying party admits of an attestation object: a map of a
/// statement whose certificates are an array, its public key a map --
/// three levels -- no tag and no float, in an authenticator's message.
const WEBAUTHN: Admission<'static> = Admission {
    depth: 3,
    length: 4096,
    tags: &[],
    floats: false,
    form: None,
};

/// What CTAP2 admits of a message of the 1024 bytes every authenticator
/// takes or more (CTAP 2.1 section 8).
const CTAP2: Admission<'static> = Admission::ctap2(2048);

/// The lines of a fixture: a name, a tab and bytes in hexadecimal.
fn fixture(text: &str) -> Vec<(&str, Vec<u8>)> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (name, hexadecimal) = line.split_once('\t').expect("a name and its bytes");
            (name, bytes(hexadecimal))
        })
        .collect()
}

/// Every attestation object of WebAuthn's test vectors -- `none`,
/// `packed`, `tpm`, `android-key`, `apple` and `fido-u2f` -- reads as a
/// map of its format, its statement and its authenticator data, in both
/// forms, and each form writes it back as the very bytes.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-7, REQ-CBOR-9. Technique: partition. Oracle: specification.
#[test]
fn every_attestation_object_of_webauthn_s_vectors_reads_and_writes_back_in_both_forms() {
    let vectors = fixture(include_str!("fixtures/webauthn/attestation-objects.txt"));
    assert_eq!(vectors.len(), 15);
    let mut formats = Vec::new();
    for (section, encoding) in vectors {
        let decoded = read(&encoding, &WEBAUTHN)
            .unwrap_or_else(|error| panic!("{section}: {}", atomos_error::said(&error)));
        let object = decoded.value.as_map().expect("a map");
        assert_eq!(object.len(), 3, "{section}");
        let format = object
            .get(&text("fmt"))
            .and_then(Value::as_text)
            .expect("a format");
        formats.push(format.to_owned());
        assert!(
            object
                .get(&text("attStmt"))
                .and_then(Value::as_map)
                .is_some(),
            "{section}"
        );
        assert!(
            object
                .get(&text("authData"))
                .and_then(Value::as_bytes)
                .is_some(),
            "{section}"
        );
        for form in [Form::Deterministic, Form::Ctap2Canonical] {
            assert_eq!(decoded.forms.departure(form), None, "{section} {form}");
            assert_eq!(
                write(&decoded.value, form).as_ref(),
                Ok(&encoding),
                "{section} {form}"
            );
        }
    }
    formats.sort();
    formats.dedup();
    assert_eq!(
        formats,
        ["android-key", "apple", "fido-u2f", "none", "packed", "tpm"]
    );
}

/// The credential's public key in each attestation object's authenticator
/// data is the first item after the credential's ID: a COSE key, a map of
/// its type and algorithm, ending where the authenticator data ends, as
/// none of the vectors carries extensions.
///
/// Verifies: REQ-CBOR-10. Technique: partition. Oracle: specification.
#[test]
fn the_public_key_in_the_authenticator_data_is_its_first_item_after_the_credential_s_id() {
    for (section, encoding) in fixture(include_str!("fixtures/webauthn/attestation-objects.txt")) {
        let object = read(&encoding, &WEBAUTHN)
            .expect("an attestation object")
            .value;
        let data = object
            .as_map()
            .and_then(|object| object.get(&text("authData")))
            .and_then(Value::as_bytes)
            .expect("authenticator data");
        // The relying party's hash, the flags, the counter and the
        // authenticator's AAGUID, then the ID's length and the ID (WebAuthn
        // section 6.5.1).
        assert_eq!(
            data[32] & 0xc0,
            0x40,
            "{section}: attested data, no extensions"
        );
        let length = usize::from(u16::from_be_bytes([data[53], data[54]]));
        let key_at = 55 + length;
        let (key, end) = read_first(&data[key_at..], &WEBAUTHN).expect("a COSE key");
        assert_eq!(key_at + end, data.len(), "{section}");
        let key = key.value.as_map().cloned().expect("a map");
        assert!(
            key.get(&integer(1)).and_then(Value::as_integer).is_some(),
            "{section}: kty"
        );
        assert!(
            key.get(&integer(3)).and_then(Value::as_integer).is_some(),
            "{section}: alg"
        );
    }
}

/// CTAP's complete encodings of `authenticatorMakeCredential` and
/// `authenticatorGetAssertion`, each command and its response: each
/// message's map read in CTAP2's canonical form, holding the parameters the
/// specification lists, and written back in that form -- and in the
/// deterministic one, which orders integer and text keys alike -- as the
/// very bytes.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-7, REQ-CBOR-8, REQ-CBOR-9. Technique: partition. Oracle: specification.
#[test]
fn ctap_s_encoded_commands_and_responses_read_and_write_back_in_its_canonical_form() {
    let messages = fixture(include_str!("fixtures/ctap/messages.txt"));
    let expected: [(&str, u8, &[i128]); 4] = [
        (
            "authenticatorMakeCredential-request",
            0x01,
            &[1, 2, 3, 4, 7],
        ),
        ("authenticatorMakeCredential-response", 0x00, &[1, 2, 3]),
        ("authenticatorGetAssertion-request", 0x02, &[1, 2, 3, 5]),
        ("authenticatorGetAssertion-response", 0x00, &[1, 2, 3, 4, 5]),
    ];
    assert_eq!(messages.len(), expected.len());
    for ((name, message), (expected_name, first, parameters)) in messages.iter().zip(expected) {
        assert_eq!(*name, expected_name);
        let [command, map @ ..] = message.as_slice() else {
            panic!("{name}: an empty message");
        };
        assert_eq!(*command, first, "{name}");
        let decoded = read(map, &CTAP2)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let keys: Vec<Value> = decoded
            .value
            .as_map()
            .map(|map| map.iter().map(|(key, _)| key.clone()).collect())
            .expect("a map");
        assert_eq!(
            keys,
            parameters
                .iter()
                .map(|&key| integer(key))
                .collect::<Vec<_>>(),
            "{name}"
        );
        for form in [Form::Ctap2Canonical, Form::Deterministic] {
            assert_eq!(
                write(&decoded.value, form).as_deref(),
                Ok(map),
                "{name} {form}"
            );
        }
    }
}

/// CTAP 2.1's sample of a U2F registration mapped to an
/// `authenticatorMakeCredential` response: written in CTAP2's canonical
/// form as its rules give it, read back so, and the COSE key the sample
/// writes inside its authenticator data read as written there.
///
/// Verifies: REQ-CBOR-1, REQ-CBOR-8, REQ-CBOR-9. Technique: partition. Oracle: specification.
#[test]
fn ctap_2_1_s_sample_response_is_written_in_its_canonical_form() {
    let fields = fixture(include_str!("fixtures/ctap/u2f-registration.txt"));
    let field = |name: &str| -> Vec<u8> {
        fields
            .iter()
            .find(|(field, _)| *field == name)
            .map(|(_, bytes)| bytes.clone())
            .expect("a field of the sample")
    };
    let (data, signature, certificate) = (field("authData"), field("sig"), field("x5c"));
    let response = map(vec![
        (integer(1), text("fido-u2f")),
        (integer(2), Value::from(data.clone())),
        (
            integer(3),
            map(vec![
                (text("sig"), Value::from(signature.clone())),
                (text("x5c"), array(vec![Value::from(certificate.clone())])),
            ]),
        ),
    ]);
    let mut expected = bytes("a3 01 68 6669646f2d753266 02 58c4");
    expected.extend(&data);
    expected.extend(bytes("03 a2 63 736967 5847"));
    expected.extend(&signature);
    expected.extend(bytes("63 783563 81 59024e"));
    expected.extend(&certificate);
    assert_eq!(write(&response, Form::Ctap2Canonical), Ok(expected.clone()));
    assert_eq!(
        read(&expected, &CTAP2).map(|decoded| decoded.value),
        Ok(response)
    );
    // The public key, after the relying party's hash, the flags, the
    // counter, the AAGUID, the key handle's two bytes of length and its
    // 64 bytes.
    let key = &data[55 + 64..];
    let decoded = read(key, &CTAP2).expect("a COSE key");
    assert_eq!(
        decoded.value,
        map(vec![
            (integer(1), integer(2)),
            (integer(3), integer(-7)),
            (integer(-1), integer(1)),
            (integer(-2), Value::from(key[10..42].to_vec())),
            (integer(-3), Value::from(key[45..77].to_vec())),
        ])
    );
    assert_eq!(
        write(&decoded.value, Form::Ctap2Canonical).as_deref(),
        Ok(key)
    );
}
