// SPDX-License-Identifier: Apache-2.0

//! The link's handshake between two ends, with no packets: each side's
//! pieces handed to the other level by level, as QUIC hands them on.

use atomos_secret::SecretBox;

use super::{Failed, Handshake, Level, Link, held_to_profile};
use crate::quic::{ContactKey, Keys, Side};

fn link(byte: u8) -> Link {
    Link::new(&ContactKey::new(SecretBox::new(Box::new([byte; 32])))).expect("a link")
}

/// Both handshakes run to their end; how each ended.
fn run(
    client: &Link,
    server: &Link,
) -> (
    Handshake,
    Handshake,
    Result<bool, Failed>,
    Result<bool, Failed>,
) {
    let mut client = Handshake::new(client, Side::Client, b"client".to_vec()).expect("a client");
    let mut server = Handshake::new(server, Side::Server, b"server".to_vec()).expect("a server");
    let (mut client_end, mut server_end) = (Ok(false), Ok(false));
    for _ in 0..4 {
        while let Some((_, bytes)) = client.outgoing() {
            if server_end.is_ok() {
                server_end = server.read(&bytes);
            }
        }
        while let Some((_, bytes)) = server.outgoing() {
            if client_end.is_ok() {
                client_end = client.read(&bytes);
            }
        }
    }
    (client, server, client_end, server_end)
}

/// `from`'s local keys seal a payload that `to`'s remote keys open.
fn carry(from: &Keys, to: &Keys) {
    let mut payload = b"evidence".to_vec();
    let tag = from
        .local
        .packet
        .seal(5, b"head", &mut payload)
        .expect("sealed");
    payload.extend_from_slice(&tag);
    assert_eq!(to.remote.packet.open(5, b"head", &mut payload), Ok(8));
    assert_eq!(&payload[..8], b"evidence");
    let mut packet = [0x41; 32];
    from.local
        .header
        .protect(1, &mut packet)
        .expect("protected");
    to.remote
        .header
        .unprotect(1, &mut packet)
        .expect("unprotected");
    assert_eq!(packet, [0x41; 32]);
}

#[test]
fn two_ends_of_one_project_complete_the_link_s_handshake_and_share_every_key() {
    let (mut client, mut server, client_end, server_end) = run(&link(1), &link(1));
    assert!(client_end.expect("the client completes"));
    assert!(server_end.expect("the server completes"));
    assert!(client.is_complete() && server.is_complete());
    assert_eq!(client.peer_parameters(), Some(&b"server"[..]));
    assert_eq!(server.peer_parameters(), Some(&b"client"[..]));
    let client_keys = client
        .handshake_keys()
        .expect("derived")
        .expect("both secrets");
    let server_keys = server
        .handshake_keys()
        .expect("derived")
        .expect("both secrets");
    carry(&client_keys, &server_keys);
    carry(&server_keys, &client_keys);
    assert!(
        client.handshake_keys().expect("derived").is_none(),
        "answered once"
    );
    let (client_keys, client_generation) =
        client.application_keys().expect("derived").expect("both");
    let (server_keys, server_generation) =
        server.application_keys().expect("derived").expect("both");
    carry(&client_keys, &server_keys);
    carry(&server_keys, &client_keys);
    assert!(
        server.application_keys().expect("derived").is_none(),
        "answered once"
    );
    // The next generation (RFC 9001 section 6): the client's new key is the
    // server's new key to read with.
    let (client_write, _, client_next) = client_generation.next().expect("updated");
    let (_, server_read, _) = server_generation.next().expect("updated");
    let mut payload = b"after an update".to_vec();
    let tag = client_write.seal(9, b"h", &mut payload).expect("sealed");
    payload.extend_from_slice(&tag);
    assert_eq!(server_read.open(9, b"h", &mut payload), Ok(15));
    assert!(client_next.next().is_ok(), "and on");
    let (mut one, mut other) = ([0; 32], [0; 32]);
    client
        .export("EXPORTER-atomos-link-evidence", b"", &mut one)
        .expect("exported");
    server
        .export("EXPORTER-atomos-link-evidence", b"", &mut other)
        .expect("exported");
    assert_eq!(one, other);
    assert!(
        client.read(&[]).expect("nothing after"),
        "complete stays complete"
    );
    assert!(format!("{client:?}").contains("complete: true"));
}

#[test]
fn each_piece_goes_at_its_level() {
    let link = link(1);
    let mut client = Handshake::new(&link, Side::Client, Vec::new()).expect("a client");
    let (level, hello) = client.outgoing().expect("a hello");
    assert_eq!(level, Level::Initial);
    assert!(
        hello.len() > 1_600,
        "a hybrid key share of ML-KEM-1024: {}",
        hello.len()
    );
    assert!(client.outgoing().is_none());
    assert!(!client.is_complete());
    let mut early = [0; 32];
    assert!(
        client.export("EXPORTER-x", b"", &mut early).is_err(),
        "before the handshake"
    );
}

#[test]
fn a_server_exports_nothing_before_the_client_s_finished() {
    let link = link(1);
    let mut client = Handshake::new(&link, Side::Client, b"client".to_vec()).expect("a client");
    let mut server = Handshake::new(&link, Side::Server, b"server".to_vec()).expect("a server");
    let (_, hello) = client.outgoing().expect("a hello");
    assert!(!server.read(&hello).expect("read"), "not complete");
    let mut levels = Vec::new();
    while let Some((level, _)) = server.outgoing() {
        levels.push(level);
    }
    assert!(
        levels.contains(&Level::Handshake),
        "its Finished is written"
    );
    let mut early = [0; 32];
    assert!(
        server.export("EXPORTER-atomos", b"", &mut early).is_err(),
        "refused before the client's Finished and the profile"
    );
    assert_eq!(early, [0; 32]);
}

#[test]
fn another_project_s_end_gets_no_handshake() {
    let (_, server, _, server_end) = run(&link(2), &link(1));
    let failed = server_end.expect_err("the binder does not verify");
    assert_eq!(failed.alert(), Some(51), "decrypt_error");
    assert!(
        failed.to_string().contains("TLS handshake failed"),
        "{}",
        atomos_error::said(&failed)
    );
    assert!(!server.is_complete());
}

#[test]
fn a_failed_handshake_reads_nothing_more_and_answers_no_key() {
    let (_, mut server, _, server_end) = run(&link(2), &link(1));
    server_end.expect_err("the binder does not verify");
    let again = server.read(&[0x16; 8]).expect_err("ended");
    assert!(
        matches!(again, Failed::Ended),
        "{}",
        atomos_error::said(&again)
    );
    assert_eq!(again.alert(), None, "its alert went with its failure");
    assert!(server.handshake_keys().is_err());
    assert!(server.application_keys().is_err());
    assert!(server.export("EXPORTER-atomos", b"", &mut [0; 32]).is_err());
    assert!(!server.is_complete());
    assert!(format!("{server:?}").contains("complete: false"));
}

#[test]
fn a_completed_handshake_outside_the_profile_is_refused_by_each_rule() {
    let group = Some("SecP384r1MLKEM1024");
    let suite = Some("TLS_AES_256_GCM_SHA384");
    let protocol = Some(&b"atomos-link"[..]);
    assert!(held_to_profile(group, suite, true, false, protocol).is_ok());
    for (refused, said) in [
        (
            held_to_profile(None, suite, true, false, protocol),
            "key exchange",
        ),
        (
            held_to_profile(Some("X25519MLKEM768"), suite, true, false, protocol),
            "key exchange",
        ),
        (
            held_to_profile(group, Some("TLS_AES_128_GCM_SHA256"), true, false, protocol),
            "suite",
        ),
        (
            held_to_profile(group, suite, false, false, protocol),
            "pre-shared key",
        ),
        (
            held_to_profile(group, suite, true, true, protocol),
            "certificate",
        ),
        (
            held_to_profile(group, suite, true, false, Some(b"h3")),
            "protocol",
        ),
    ] {
        let failed = refused.expect_err("refused");
        assert_eq!(failed.alert(), Some(40), "handshake_failure");
        assert!(
            failed.to_string().contains(said),
            "{}",
            atomos_error::said(&failed)
        );
    }
    let refused = Failed::from(crate::Refused::policy("refused"));
    assert_eq!(refused.alert(), Some(80));
    assert_eq!(link(1).version().number(), link(1).version().number());
    assert!(format!("{:?}", link(1)).contains("Link"));
}

#[test]
fn each_level_of_openssl_s_is_the_provider_s_of_its_name() {
    use atomos_openssl::quic as tls;
    assert_eq!(Level::from(tls::Level::Initial), Level::Initial);
    assert_eq!(Level::from(tls::Level::Handshake), Level::Handshake);
    assert_eq!(Level::from(tls::Level::Application), Level::Application);
}
