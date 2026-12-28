// SPDX-License-Identifier: Apache-2.0

//! The plugin's messages held to Google's own protobuf runtime: Debian's
//! `protoc` (`protobuf-compiler`), given Kubernetes' own schema of KMS v2,
//! decodes every response the plugin writes to the fields the plugin meant
//! and encodes that text again to exactly the plugin's bytes; it encodes
//! requests -- annotations of a map included, a seed sealed by the plugin
//! -- that the plugin reads to the values the text says; and where a
//! request gives a field or a map's key twice, protoc decodes the value the
//! plugin reads.
//!
//! The schema is `staging/src/k8s.io/kms/apis/v2/api.proto` of
//! <https://github.com/kubernetes/kubernetes> at the tag `v1.37.4` (commit
//! `f1f5c455cad34a306c94bf844cc68f5feb1ee861`, the file's Git object
//! `be4752f477ec7b35251f41a1b378f7e845b61abe`), unchanged (Apache-2.0),
//! laid at its Go import path; k3s `v1.37.4+k3s1` builds its API server
//! from a fork whose file is the same object. `SHA256SUMS` beside it holds
//! it to that, before protoc reads it. The plugin's field numbers are its
//! own reading of the file; the oracle's are protoc's, so that the two
//! share nothing.

mod common;

use std::io::Write as _;
use std::process::Stdio;

use atomos_kms::message::{
    DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, Method, SEED, StatusResponse,
};
use atomos_kms::plugin::Plugin;
use atomos_secret::{KEY, SecretBox};

/// Where the schema is: protoc's import path.
const SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kms-proto");

/// The file that defines the service, under [`SCHEMA`].
const SERVICE: &str = "k8s.io/kms/apis/v2/api.proto";

/// The SHA-256 of `bytes`, in hexadecimal.
fn sha256(bytes: &[u8]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::sha256(bytes))
}

/// The schema held to `SHA256SUMS`: the file it names is the one
/// Kubernetes published, and no other `.proto` lies beside it.
fn pinned() {
    let sums = std::fs::read_to_string(format!("{SCHEMA}/SHA256SUMS")).expect("SHA256SUMS");
    let mut named = Vec::new();
    for line in sums.lines() {
        let (hash, name) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("not a line of SHA256SUMS: {line}"));
        let bytes = std::fs::read(format!("{SCHEMA}/{name}"))
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(
            sha256(&bytes),
            hash,
            "{name} is not the file Kubernetes published"
        );
        named.push(name.to_owned());
    }
    let mut found = Vec::new();
    let mut directories = vec![std::path::PathBuf::from(SCHEMA)];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("the schema's directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "proto")
            {
                let relative = path.strip_prefix(SCHEMA).expect("under the schema");
                found.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    assert_eq!(found, named, "every file of the schema is pinned");
}

/// Verifies: REQ-KMS-6. Technique: partition. Oracle: specification.
/// The pinned file's SHA-256, taken from Kubernetes' tag.
#[test]
fn the_schema_is_the_one_kubernetes_published() {
    pinned();
}

/// What protoc writes, run with `arguments` and given `input`, after the
/// schema is held to its pin.
///
/// # Panics
///
/// Where protoc is not there, or fails.
fn protoc(arguments: &[&str], input: &[u8]) -> Vec<u8> {
    pinned();
    let mut child = atomos_testkit::run::command("protoc")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!(
                "protoc (is protobuf-compiler installed?): {}",
                atomos_error::said(&error)
            )
        });
    let mut stdin = child.stdin.take().expect("its input");
    let input = input.to_vec();
    let writing = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().expect("protoc ran");
    writing
        .join()
        .expect("the input written")
        .expect("protoc took its input");
    assert!(
        output.status.success(),
        "protoc {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// `bytes` as message `message` of the schema, in protobuf's text format.
fn decoded(message: &str, bytes: &[u8]) -> String {
    let text = protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--decode=v2.{message}"),
            SERVICE,
        ],
        bytes,
    );
    String::from_utf8(text).expect("protoc's text is UTF-8")
}

/// `text` in protobuf's text format, encoded as message `message`.
fn encoded(message: &str, text: &str) -> Vec<u8> {
    protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--encode=v2.{message}"),
            SERVICE,
        ],
        text.as_bytes(),
    )
}

/// `bytes` as a quoted string of the text format, every byte an octal
/// escape: what protoc reads whatever the bytes are.
fn quoted(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut quoted = String::from("\"");
    for byte in bytes {
        write!(quoted, "\\{byte:03o}").expect("a string takes what is written");
    }
    quoted.push('"');
    quoted
}

/// The plugin every test asks.
fn office() -> Plugin {
    common::plugin("office", 1, [0x5a; KEY])
}

/// Verifies: REQ-KMS-7. Technique: differential. Oracle: reference.
/// protoc (Google's C++ runtime) over Kubernetes' own schema.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_decodes_every_response_to_the_fields_the_plugin_wrote() {
    let plugin = office();
    let key_id = plugin.key_id().to_string();
    let status = plugin.status().written();
    assert_eq!(
        decoded("StatusResponse", &status),
        format!("version: \"v2\"\nhealthz: \"ok\"\nkey_id: \"{key_id}\"\n")
    );
    let unhealthy = StatusResponse {
        healthz: "the key is not given".to_owned(),
        key_id: String::new(),
    };
    // proto3 leaves out a field at its default: an empty key ID.
    assert_eq!(
        decoded("StatusResponse", &unhealthy.written()),
        "version: \"v2\"\nhealthz: \"the key is not given\"\n"
    );
    let encrypted = EncryptResponse {
        ciphertext: (0..=255).collect(),
        key_id: key_id.clone(),
    };
    let text = decoded("EncryptResponse", &encrypted.written());
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].starts_with("ciphertext: \""), "{text}");
    assert_eq!(lines[1], format!("key_id: \"{key_id}\""));
    let decrypted = DecryptResponse {
        plaintext: SecretBox::new(Box::new(vec![0xee; SEED])),
    };
    let text = decoded("DecryptResponse", decrypted.written().expose_secret());
    assert_eq!(text, format!("plaintext: \"{}\"\n", "\\356".repeat(SEED)));
}

/// Verifies: REQ-KMS-7. Technique: differential, metamorphic. Oracle: reference.
/// protoc encodes what it decoded of the plugin's bytes to the same bytes.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_encodes_what_it_decoded_to_the_bytes_the_plugin_wrote() {
    let plugin = office();
    let sealed = plugin
        .encrypt(&EncryptRequest {
            plaintext: atomos_secret::bytes(&[0x42; SEED]),
            uid: String::new(),
        })
        .expect("sealed");
    let responses = [
        ("StatusResponse", plugin.status().written()),
        ("EncryptResponse", sealed.written()),
        (
            "DecryptResponse",
            DecryptResponse {
                plaintext: SecretBox::new(Box::new((0..32).collect())),
            }
            .written()
            .expose_secret()
            .clone(),
        ),
    ];
    for (message, written) in responses {
        let text = decoded(message, &written);
        assert_eq!(encoded(message, &text), written, "{message}: {text}");
    }
}

/// Verifies: REQ-KMS-6. Technique: differential. Oracle: reference.
/// protoc's encoding of requests written in the text format, every field and a
/// map.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_encodes_requests_the_plugin_reads_as_their_text_says() {
    let seed: Vec<u8> = (100..132).collect();
    let text = format!(
        "plaintext: {}\nuid: \"0b0e6a3c-7f5e-4f5f-8f1a-2b3c4d5e6f70\"\n",
        quoted(&seed)
    );
    let request = EncryptRequest::read(&encoded("EncryptRequest", &text)).expect("read");
    assert_eq!(request.plaintext.expose_secret(), seed.as_slice());
    assert_eq!(request.uid, "0b0e6a3c-7f5e-4f5f-8f1a-2b3c4d5e6f70");
    let text = format!(
        "ciphertext: {}\nuid: \"u\"\nkey_id: \"office.1.ab\"\n\
         annotations {{ key: \"wrap.example.com/key\" value: {} }}\n\
         annotations {{ key: \"a.example.org/n\" value: \"\" }}\n",
        quoted(&[0, 1, 255]),
        quoted(b"\x00\xff"),
    );
    let request = DecryptRequest::read(&encoded("DecryptRequest", &text)).expect("read");
    assert_eq!(request.ciphertext, [0, 1, 255]);
    assert_eq!(request.uid, "u");
    assert_eq!(request.key_id, "office.1.ab");
    let annotations: Vec<(&str, &[u8])> = request
        .annotations
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_slice()))
        .collect();
    assert_eq!(
        annotations,
        [
            ("a.example.org/n", &[][..]),
            ("wrap.example.com/key", &[0x00, 0xff][..])
        ]
    );
    // Nothing but defaults: protoc writes no byte, the plugin reads the
    // defaults.
    assert_eq!(encoded("StatusRequest", ""), Vec::<u8>::new());
    assert_eq!(
        DecryptRequest::read(&encoded("DecryptRequest", "")).expect("read"),
        DecryptRequest::default()
    );
}

/// Verifies: REQ-KMS-8. Technique: differential, scenario. Oracle: reference.
/// protoc as the API server's encoder: a `DecryptRequest` it encodes of a seed
/// the plugin sealed opens to the seed.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_encodes_a_decrypt_request_of_a_sealed_seed_that_opens() {
    let plugin = office();
    let seed = [0x99; SEED];
    let sealed = plugin
        .encrypt(&EncryptRequest {
            plaintext: atomos_secret::bytes(&seed),
            uid: String::new(),
        })
        .expect("sealed");
    let text = format!(
        "ciphertext: {}\nuid: \"r\"\nkey_id: \"{}\"\n",
        quoted(&sealed.ciphertext),
        sealed.key_id
    );
    let answer = plugin
        .answer(Method::Decrypt, &encoded("DecryptRequest", &text))
        .expect("opened");
    assert_eq!(
        decoded("DecryptResponse", answer.expose_secret()),
        format!("plaintext: \"{}\"\n", "\\231".repeat(SEED))
    );
}

/// Verifies: REQ-KMS-6. Technique: differential. Oracle: reference.
/// protoc decodes a request that gives a field twice to the last, as the
/// plugin reads it; of a map's key given twice it shows both entries in the
/// wire's order, its text being the wire's, and the plugin keeps the later,
/// as protobuf's language guide says of maps: "if there are duplicate map
/// keys the last key seen is used".
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_decodes_a_field_given_twice_to_the_value_the_plugin_reads() {
    let first = encoded(
        "DecryptRequest",
        "uid: \"first\"\nannotations { key: \"a.example.com/k\" value: \"\\001\" }\n",
    );
    let second = encoded(
        "DecryptRequest",
        "uid: \"second\"\nannotations { key: \"a.example.com/k\" value: \"\\002\" }\n",
    );
    let both = [first, second].concat();
    assert_eq!(
        decoded("DecryptRequest", &both),
        "uid: \"second\"\n\
         annotations {\n  key: \"a.example.com/k\"\n  value: \"\\001\"\n}\n\
         annotations {\n  key: \"a.example.com/k\"\n  value: \"\\002\"\n}\n"
    );
    let request = DecryptRequest::read(&both).expect("read");
    assert_eq!(request.uid, "second");
    let annotations: Vec<(&str, &[u8])> = request
        .annotations
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_slice()))
        .collect();
    assert_eq!(annotations, [("a.example.com/k", &[2][..])]);
}
