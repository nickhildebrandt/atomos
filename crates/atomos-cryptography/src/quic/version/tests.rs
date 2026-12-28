// SPDX-License-Identifier: Apache-2.0

//! A version's constants: RFC 9001 appendix A.1's Initial secrets and A.4's
//! Retry tag, and the refusals.

use super::Version;

fn hex(text: &str) -> Vec<u8> {
    atomos_hexadecimal::decode::<Vec<u8>>(text).expect("hex")
}

#[test]
fn version_1_s_initial_secrets_are_appendix_a1_s() {
    let (client, server) = Version::quic_v1()
        .initial_secrets(&hex("8394c8f03e515708"))
        .expect("derived");
    assert_eq!(
        client.secret.expose_secret().to_vec(),
        hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    );
    assert_eq!(
        server.secret.expose_secret().to_vec(),
        hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    );
}

#[test]
fn a_retry_to_an_identity_longer_than_20_bytes_is_refused() {
    let version = Version::quic_v1();
    assert!(version.retry_tag(&[0; 21], b"retry").is_err());
    assert!(version.retry_tag(&[0; 20], b"retry").is_ok());
    assert!(!version.retry_is_valid(&[0; 21], &[0; 40]));
    assert!(
        !version.retry_is_valid(&[0; 8], &[0; 15]),
        "shorter than a tag"
    );
}

#[test]
fn a_version_prints_its_number_alone() {
    assert_eq!(
        format!("{:?}", Version::quic_v1()),
        "Version { number: 0x00000001, .. }"
    );
    assert_eq!(Version::quic_v1().number(), 1);
}
