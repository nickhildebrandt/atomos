// SPDX-License-Identifier: Apache-2.0

//! The standard as data, read as a caller reads it: every purpose and every
//! standing exception has its one row, every row says what it is and where
//! the code stands, and the rows this crate holds say what the profile its
//! code reads says, and are held by it alone.

use std::fmt::Write as _;

use atomos_cryptography::key::{Kind, RsaBits};
use atomos_cryptography::password::Cost;
use atomos_cryptography::policy::{self, Exception, Profile, Purpose, Status};
use atomos_cryptography::{chap, derive, digest, mac, object, password, seal, tls};

/// The internal CA's profile (decision 0346).
const P384: policy::CertificateProfile = policy::INTERNAL_CERTIFICATES;

/// The same, of Ed25519 keys.
const ED25519: policy::CertificateProfile = policy::CertificateProfile {
    key: Kind::Ed25519,
    ..P384
};

/// The same, of RSA keys.
const RSA: policy::CertificateProfile = policy::CertificateProfile {
    key: Kind::Rsa(RsaBits::B4096),
    ..P384
};

#[test]
fn every_purpose_has_its_one_row_in_the_standard_s_order() {
    for (index, purpose) in Purpose::ALL.into_iter().enumerate() {
        assert_eq!(purpose as usize, index, "{purpose:?}");
        assert_eq!(purpose.row().purpose, purpose);
    }
}

#[test]
fn every_standing_exception_has_its_one_row_and_its_identifier() {
    for (index, exception) in Exception::ALL.into_iter().enumerate() {
        assert_eq!(exception as usize, index, "{exception:?}");
        assert_eq!(exception.row().exception, exception);
        assert!(exception.word().starts_with("EX-"));
    }
    let words: std::collections::BTreeSet<_> =
        Exception::ALL.into_iter().map(Exception::word).collect();
    assert_eq!(words.len(), Exception::ALL.len());
    assert_eq!(Exception::Ex3b.word(), "EX-3b");
}

/// Verifies: REQ-CRYPTO-39. Technique: exhaustive. Oracle: specification
/// (the coordinator's ruling of 2026-12-30 on block oaepbinding's review:
/// EX-3 is the TPM's own keys' alone, and its reason names why each size
/// of a TPM's endorsement key is taken).
///
/// The one purpose that cites EX-3 is what lives inside a TPM; the
/// exception's row names each key a TPM's maker certifies with the EK
/// Credential Profile's template it comes from, and the OAEP by which an
/// RSA key's credential is encrypted.
#[test]
fn the_tpm_s_exception_is_cited_by_the_tpm_s_own_keys_alone() {
    let citing: Vec<Purpose> = Purpose::ALL
        .into_iter()
        .filter(|purpose| purpose.row().exception == Some(Exception::Ex3))
        .collect();
    assert_eq!(citing, [Purpose::Tpm]);
    let row = Exception::Ex3.row();
    for (key, template) in [
        ("P-256", "L-2"),
        ("RSA-2048", "L-1"),
        ("P-384", "H-3"),
        ("RSA-3072", "H-6"),
        ("RSA-4096", "H-7"),
    ] {
        assert!(row.algorithm.contains(key), "{key}");
        assert!(
            row.constraint.contains(&format!("{key} ({template})")),
            "{key}"
        );
        assert!(Purpose::Tpm.row().primary.contains(key), "{key}");
    }
    assert!(row.algorithm.contains("RSAES-OAEP"));
    assert!(row.place.starts_with("keys inside a TPM"));
}

#[test]
fn every_row_says_its_algorithm_its_parameters_a_source_and_where_the_code_stands() {
    for row in Purpose::ALL.map(Purpose::row) {
        assert!(!row.primary.is_empty(), "{:?}", row.purpose);
        assert!(!row.parameters.is_empty(), "{:?}", row.purpose);
        assert!(!row.sources.is_empty(), "{:?}", row.purpose);
        match row.status {
            Status::Planned { item, .. } => {
                assert!(item.is_none_or(planned), "{:?}: {item:?}", row.purpose);
            }
            Status::Delegated { to } => assert!(!to.is_empty(), "{:?}", row.purpose),
            Status::Held(_) | Status::Unbuilt => {}
        }
    }
    for row in Exception::ALL.map(Exception::row) {
        for text in [row.place, row.algorithm, row.constraint, row.ends] {
            assert!(!text.is_empty(), "{:?}", row.exception);
        }
    }
    assert!(planned("phase 2, items 2, 3 and 18"));
    assert!(!planned("phase 2, item 29"));
    assert!(!planned("phase 2, items 3 and"));
}

/// Whether `item` names items of the standard's phase-2 plan, 1 to 28 and
/// 1a, as a row and `ci/cryptography-dependents.tsv` write them.
fn planned(item: &str) -> bool {
    let Some(items) = item
        .strip_prefix("phase 2, items ")
        .or_else(|| item.strip_prefix("phase 2, item "))
    else {
        return false;
    };
    items
        .split(", ")
        .flat_map(|part| part.split(" and "))
        .flat_map(|part| part.split(" to "))
        .all(|number| number == "1a" || number.parse::<u8>().is_ok_and(|n| (1..=28).contains(&n)))
}

/// Verifies: REQ-CRYPTO-4. Technique: partition (each kind of the internal
/// CA's key). Oracle: specification (decision 0346: the profile's algorithm
/// by its key's kind, and its lifetimes).
#[test]
fn the_internal_ca_s_profile_says_its_algorithm_by_its_key_s_kind() {
    for (profile, said) in [
        (&P384, "ECDSA P-384 with SHA-384"),
        (&ED25519, "Ed25519"),
        (&RSA, "RSA-4096, PKCS#1 v1.5 over SHA-256"),
    ] {
        assert_eq!(Profile::Certificates(profile).primary(), said);
    }
    assert_eq!(
        Profile::Certificates(&P384).parameters().as_deref(),
        Some(
            "a root valid 3650 days, until 2035-12-31 at the latest; intermediates 365 days; \
             serials of 159 bits; name constraints"
        )
    );
}

/// Verifies: REQ-CRYPTO-4. Technique: partition (every held row, the
/// object seal's among them). Oracle: specification (each row's words are
/// its profile's, the profile its code reads).
#[test]
fn a_held_row_says_what_the_profile_its_code_reads_says() {
    let mut held = Vec::new();
    for row in Purpose::ALL.map(Purpose::row) {
        let Status::Held(profile) = row.status else {
            continue;
        };
        held.push(row.purpose);
        assert_eq!(profile.primary(), row.primary, "{:?}", row.purpose);
        if let Some(parameters) = profile.parameters() {
            assert_eq!(parameters, row.parameters, "{:?}", row.purpose);
        }
    }
    assert_eq!(
        held,
        [
            Purpose::TlsServerKeyAgreement,
            Purpose::TlsClientKeyAgreement,
            Purpose::TlsVersionsAndSuites,
            Purpose::SshKeyAgreement,
            Purpose::SshCiphersAndMacs,
            Purpose::PppAuthentication,
            Purpose::LongLivedAead,
            Purpose::OneTimeAead,
            Purpose::SealedObjects,
            Purpose::FormatDigest,
            Purpose::Identifiers,
            Purpose::PasswordDerivation,
            Purpose::Mac,
            Purpose::Randomness,
            Purpose::LinkKeyAgreement,
            Purpose::QuicPacketProtection,
            Purpose::ProtocolChecksum,
            Purpose::ForeignSignatures,
            Purpose::SignedTokens,
            Purpose::OneTimePasswords,
            Purpose::PdfSecurityHandlers,
        ]
    );
    // SSH's signatures are planned for the host key alone, which moves into
    // the TPM (D-20261225-0413-7): what the code does today, Ed25519 for
    // every key, is the SSH profile's, the one sshd and the clients read.
    let row = Purpose::SshSignatures.row();
    let Status::Planned {
        today: Some(Profile::SshSignatures(today)),
        row: "M4.24",
        ..
    } = row.status
    else {
        panic!(
            "SSH's signatures are planned for the host key: {:?}",
            row.status
        );
    };
    assert_eq!(*today, policy::SSH);
    // HKDF is built as its row says, the P-384 scalar with it, and planned
    // for what is still done beside it: the vault's map of a key between
    // curves (item 3).
    let row = Purpose::KeyDerivation.row();
    let Status::Planned {
        item: Some("phase 2, item 3"),
        today: Some(today),
        ..
    } = row.status
    else {
        panic!("key derivation is planned for item 3, with what it does today");
    };
    assert_eq!(today.primary(), row.primary);
    assert_eq!(today.parameters().as_deref(), Some(row.parameters));
    // The TLS rows are held by the profiles each peer chooses (the owner,
    // D-20261227-1555-8 and D-20261227-2253-12): their words, written out.
    assert_eq!(
        Profile::TlsServers.primary(),
        "to atomos's machines SecP384r1MLKEM1024 alone; to the outside \
         SecP384r1MLKEM1024:X25519MLKEM768 in one tuple, the share a visitor sent taken"
    );
    assert_eq!(
        Profile::TlsClients.primary(),
        "to atomos's machines SecP384r1MLKEM1024 alone, its share sent; to the world \
         SecP384r1MLKEM1024:X25519MLKEM768, the share of the second sent"
    );
    assert_eq!(
        Profile::TlsVersions.parameters().as_deref(),
        Some(
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; only a declared exception's \
             tls_1_2 for one server or site relaxes it, to TLS 1.2's \
             ECDHE+AES256+AESGCM:ECDHE+CHACHA20"
        )
    );
    // The MAC is built as its row says (roadmap M4.39): a key of atomos's
    // own of 256 bits by its type, and each key whose length a protocol
    // fixes named, by its protocol and its place.
    assert_eq!(
        Profile::Mac(&policy::MAC).parameters().as_deref(),
        Some(
            "a key of at least 256 bits, atomos's own of 32 bytes by its type; one whose length a \
             protocol fixes taken at that length (EX-5), a TSIG secret held to 32 bytes where it \
             is read: a TSIG secret a DNS provider gives (atomos-dyndns, and atomos-testd's \
             provider), SigV4's chain from AWS4 and a secret access key (atomos-s3), TLS 1.3's \
             finished key for a PSK binder (the link's fuzz harness), TPM 2.0's KDFa and \
             credential integrity (tpm_credential); compared in constant time; 256-bit tags, or \
             HMAC-SHA-384's or HMAC-SHA-512's where a protocol names that digest; truncated where \
             the protocol truncates them"
        )
    );
}

/// Verifies: REQ-CRYPTO-4. Technique: partition (the planned SSH
/// signatures' row). Oracle: specification (what sshd and the clients are
/// given today, `policy::SSH`).
/// What SSH's signatures do today, the profile the planned row names,
/// says Ed25519 for every key -- each list as sshd and the clients are
/// given it -- and is not the row's words, which the TPM's host key
/// amends.
#[test]
fn ssh_s_signatures_say_what_the_code_does_today_and_not_the_row() {
    let row = Purpose::SshSignatures.row();
    let Status::Planned {
        today: Some(today @ Profile::SshSignatures(_)),
        ..
    } = row.status
    else {
        panic!("SSH's signatures are planned: {:?}", row.status);
    };
    assert_eq!(
        today.primary(),
        "host keys ssh-ed25519-cert-v01@openssh.com,ssh-ed25519; persons' keys \
         ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,\
         sk-ssh-ed25519-cert-v01@openssh.com; authorities ssh-ed25519"
    );
    assert_eq!(
        today.parameters().as_deref(),
        Some(
            "a machine's own keys ssh-ed25519 alone, the backup's host key and its machines' \
             keys among them; RSA, ECDSA and DSA refused"
        )
    );
    assert_ne!(today.primary(), row.primary);
    assert_ne!(today.parameters().as_deref(), Some(row.parameters));
}

/// Verifies: REQ-CRYPTO-4. Technique: scenario (each held profile's code
/// run once: a seal, a digest, the object seal). Oracle: specification
/// (what the code writes has the lengths and the cipher its profile names).
#[test]
fn the_code_does_what_its_profile_says() {
    // A seal is a nonce, the sealed bytes and a tag, of the profile's
    // lengths, under a key of its cipher's.
    let key = atomos_secret::SecretBox::new(Box::new([1; atomos_secret::KEY]));
    let sealed = seal::seal(&key, b"plain", b"about").expect("sealed");
    assert_eq!(sealed.len(), policy::SEAL.nonce + 5 + policy::SEAL.tag);
    assert_eq!(policy::SEAL.aead.key(), atomos_secret::KEY);
    // An object is sealed in segments of the profile's length, each with
    // its tag, under the profile's cipher, its key wrapped by the seal.
    let profile = policy::OBJECT_SEAL;
    let (mut writer, wrapped) = object::Sealer::new(&key, b"about", Vec::new()).expect("a writer");
    std::io::Write::write_all(&mut writer, &vec![0; profile.segment + 1]).expect("written");
    let sealed = writer.finish().expect("sealed");
    assert_eq!(sealed.len(), profile.segment + 1 + 2 * profile.tag);
    assert_eq!(wrapped.len(), seal::NONCE + atomos_secret::KEY + seal::TAG);
    assert_eq!(object::CIPHER, profile.aead.word());
    assert_eq!(object::NONCE, profile.nonce);
    assert_eq!(*profile.wrap, policy::SEAL);
    assert_eq!(profile.aead.key(), atomos_secret::KEY);
    // A MAC is its digest's length, under a key of atomos's own of the
    // profile's floor of 256 bits, the seal's key's length.
    let mac = mac::Key::new(&key).expect("a key");
    assert_eq!(policy::MAC.floor, 256);
    assert_eq!(atomos_secret::KEY * 8, policy::MAC.floor);
    assert_eq!(mac.digest(), policy::MAC.digest);
    assert_eq!(mac::LENGTH, policy::MAC.digest.length());
    let made: [u8; mac::LENGTH] = mac.sign(b"m").expect("signed");
    assert_ne!(made, [0; mac::LENGTH]);
    // CHAP's response is an MD5 digest, as its row and RFC 1994 say.
    let response = chap::response(1, &atomos_secret::bytes(b"s"), b"c").expect("MD5");
    assert_eq!(response.len(), chap::LENGTH);
    assert_eq!(chap::LENGTH, 16);
    assert!(
        Purpose::PppAuthentication
            .row()
            .parameters
            .starts_with("MD5 over")
    );
    // A P-384 scalar is reduced from bytes of twice the curve's 192 bits
    // of strength and more, of the profile's digest.
    assert!(policy::KEY_DERIVATION.scalar.length() * 8 >= 2 * 192);
    assert_eq!(policy::KEY_DERIVATION.scalar.word(), "SHA-384");
    // HKDF runs over the profile's digest: 255 of its blocks and no more.
    let most = 255 * policy::KEY_DERIVATION.digest.length();
    assert!(derive::subkey(&[2; 32], b"label", &mut vec![0; most]).is_ok());
    assert!(derive::subkey(&[2; 32], b"label", &mut vec![0; most + 1]).is_err());
    // The cost a key is made with, the floor and the ceiling are the
    // profile's, and a salt shorter than its salt is none.
    assert_eq!(Cost::DEFAULT, policy::PASSWORD.default);
    assert_eq!(Cost::FLOOR, policy::PASSWORD.floor);
    assert_eq!(Cost::CEILING, policy::PASSWORD.ceiling);
    assert!(password::Salt::new(&[0; policy::PASSWORD.salt - 1]).is_err());
    assert!(password::Salt::new(&[0; policy::PASSWORD.salt]).is_ok());
    // A digest is its length.
    assert_eq!(digest::content(b"").len(), policy::Digest::Sha256.length());
    for (digest, name, length) in [
        (policy::Digest::Sha256, "SHA-256", 32),
        (policy::Digest::Sha384, "SHA-384", 48),
        (policy::Digest::Sha512, "SHA-512", 64),
    ] {
        assert_eq!((digest.word(), digest.length()), (name, length));
    }
    assert_eq!(policy::TlsVersion::Tls13.word(), "TLS 1.3");
    // The protocol checksums are the digests their row names, each of its
    // length, and the row stands under the exception for what a peer
    // dictates.
    let row = Purpose::ProtocolChecksum.row();
    for checksum in digest::Checksum::ALL {
        assert!(row.primary.contains(checksum.word()), "{checksum:?}");
        assert_eq!(
            checksum.of(b"").expect("computed").len(),
            checksum.length(),
            "{checksum:?}"
        );
    }
    assert_eq!(row.exception, Some(Exception::Ex5));
    assert!(Exception::Ex5.row().place.contains("S3's checksums"));
    // A signature someone else made is verified on NIST's three curves and
    // RSA from the floor up, under the exception for what a peer dictates.
    let row = Purpose::ForeignSignatures.row();
    assert_eq!(policy::FOREIGN_SIGNATURES.rsa_floor, 2048);
    assert_eq!(
        policy::FOREIGN_SIGNATURES
            .curves
            .iter()
            .map(|curve| (curve.word(), curve.order_length()))
            .collect::<Vec<_>>(),
        [("P-256", 32), ("P-384", 48), ("P-521", 66)]
    );
    assert_eq!(row.exception, Some(Exception::Ex5));
    assert!(
        Exception::Ex5
            .row()
            .place
            .contains("a signature someone else made")
    );
}

/// Verifies: decision 0066 as amended by D-20261227-1555-8 and
/// D-20261227-2253-12. Technique: specification-based, each peer's profile
/// and each allowance. Oracle: the decisions' groups, versions and suites.
#[test]
fn each_peer_is_asked_in_its_profile_and_an_exception_adds_only_what_it_allows() {
    use policy::Allowance::{ClassicalKeyAgreement, Tls12};

    // Each peer's profile is the one the policy names for it: the highest
    // level alone between atomos machines, the highest and the middle to
    // and from the outside, the classical groups and TLS 1.2 only where a
    // declared exception allows them -- and TLS 1.2's suites never without
    // it.
    assert_eq!(tls::GROUPS, policy::TLS_FOREIGN.groups);
    assert_eq!(policy::Peer::Own.tls(), &policy::TLS_OWN);
    assert_eq!(policy::Peer::Visitor(None).tls(), &policy::TLS_SERVING);
    assert_eq!(policy::Peer::Foreign(None).tls(), &policy::TLS_FOREIGN);
    for profile in [policy::TLS_OWN, policy::TLS_SERVING, policy::TLS_FOREIGN] {
        assert_eq!(profile.oldest, policy::TlsVersion::Tls13, "{profile:?}");
        assert_eq!(profile.tls12_suites, None, "{profile:?}");
        assert_eq!(profile.tls13_suites, policy::TLS13_SUITES, "{profile:?}");
        assert!(!profile.groups.contains("X25519:"), "{profile:?}");
        assert!(!profile.groups.contains("secp"), "{profile:?}");
    }
    assert_eq!(policy::TLS_OWN.groups, format!("*{}", policy::HIGHEST));
    assert_eq!(
        policy::TLS_SERVING.groups,
        format!("{}:{}", policy::HIGHEST, policy::MIDDLE)
    );
    assert_eq!(
        policy::TLS_FOREIGN.groups,
        format!("{}:*{}", policy::HIGHEST, policy::MIDDLE)
    );
    // A declared exception adds the classical groups after the strict
    // ones -- a tuple of their own for a server, so that its order holds --
    // and TLS 1.2 by ECDHE where it allows that.
    let classical = format!("{}:*{}", policy::TLS_FOREIGN.groups, policy::CLASSICAL);
    let served = format!("{}/{}", policy::TLS_SERVING.groups, policy::CLASSICAL);
    for (peer, groups, oldest, tls12_suites) in [
        (
            policy::Peer::Foreign(Some(ClassicalKeyAgreement)),
            &classical,
            policy::TlsVersion::Tls13,
            None,
        ),
        (
            policy::Peer::Foreign(Some(Tls12)),
            &classical,
            policy::TlsVersion::Tls12,
            Some(policy::TLS12_SUITES),
        ),
        (
            policy::Peer::Visitor(Some(ClassicalKeyAgreement)),
            &served,
            policy::TlsVersion::Tls13,
            None,
        ),
        (
            policy::Peer::Visitor(Some(Tls12)),
            &served,
            policy::TlsVersion::Tls12,
            Some(policy::TLS12_SUITES),
        ),
    ] {
        let profile = peer.tls();
        assert_eq!(
            (profile.groups, profile.oldest, profile.tls12_suites),
            (groups.as_str(), oldest, tls12_suites),
            "{peer:?}"
        );
        assert_eq!(profile.tls13_suites, policy::TLS13_SUITES, "{peer:?}");
    }
    // Each allowance is read back from its word, and its finding says what
    // it costs in plain words: the recorded connection read once a quantum
    // computer comes, and TLS 1.2's open handshake for TLS 1.2 alone.
    for allowance in policy::Allowance::ALL {
        assert_eq!(policy::Allowance::named(allowance.word()), Some(allowance));
        assert!(
            allowance.cost().contains("without a post-quantum exchange")
                && allowance.cost().contains("once a quantum computer"),
            "{allowance:?}"
        );
        assert_eq!(
            allowance.cost().contains("TLS 1.2"),
            allowance == Tls12,
            "{allowance:?}"
        );
    }
    assert_eq!(policy::Allowance::named("tls_1_3"), None);
}

/// Verifies: REQ-CRYPTO-157, D-20261227-2253-12. Technique: partition,
/// every peer and every allowance. Oracle: specification (the SSH profile's
/// key exchange; BSI TR-02102-4 2026-01 Table 2 and RFC 9142 section 5 for
/// the classical list).
///
/// SSH's key exchange is the profile's with every end, and only towards a
/// server a declared exception names -- whatever it allows, as SSH has no
/// TLS 1.2 -- the classical exchanges after it: X25519, P-384, P-256 and
/// group 16, none of them a group exchange, group 14 or SHA-1's.
#[test]
fn ssh_asks_every_peer_for_the_profile_s_exchange_and_an_exception_adds_the_classical_after_it() {
    use policy::Allowance::{ClassicalKeyAgreement, Tls12};
    use policy::Peer;
    for peer in [
        Peer::Own,
        Peer::Visitor(None),
        Peer::Visitor(Some(ClassicalKeyAgreement)),
        Peer::Visitor(Some(Tls12)),
        Peer::Foreign(None),
    ] {
        assert_eq!(
            peer.ssh_key_exchange(),
            policy::SSH.key_exchange,
            "{peer:?}"
        );
    }
    for allowance in policy::Allowance::ALL {
        assert_eq!(
            Peer::Foreign(Some(allowance)).ssh_key_exchange(),
            format!("{},{}", policy::SSH.key_exchange, policy::SSH_CLASSICAL),
            "{allowance:?}"
        );
    }
    assert_eq!(
        policy::SSH_CLASSICAL.split(',').collect::<Vec<_>>(),
        [
            "curve25519-sha256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp256",
            "diffie-hellman-group16-sha512"
        ]
    );
    // The classical groups are TLS's, in TLS's order: X25519, then P-384,
    // then P-256.
    let curves: Vec<&str> = policy::SSH_CLASSICAL
        .split(',')
        .filter_map(|exchange| match exchange {
            "curve25519-sha256" => Some("X25519"),
            "ecdh-sha2-nistp384" => Some("secp384r1"),
            "ecdh-sha2-nistp256" => Some("secp256r1"),
            _ => None,
        })
        .collect();
    assert_eq!(curves.join(":"), policy::CLASSICAL);
}

/// Verifies: REQ-CRYPTO-157, D-20261227-2253-12. Technique: partition --
/// every peer, every allowance. Oracle: BSI TR-02102-4 (2026-01) Tables 3
/// and 4, as the brief bounds them.
///
/// SSH's ciphers and MACs are the profile's with every peer, and towards a
/// server a declared exception names the profile's first, then the others
/// the TR recommends: AES in GCM or in CTR mode, CTR only beside a MAC over
/// what it sealed -- every MAC encrypt-then-MAC -- no `umac-64`, no
/// `hmac-sha1`, and nothing else.
#[test]
fn ssh_widens_its_ciphers_and_macs_for_an_excepted_server_alone_within_the_tr() {
    use policy::Allowance::{ClassicalKeyAgreement, Tls12};
    use policy::Peer;
    for peer in [
        Peer::Own,
        Peer::Visitor(None),
        Peer::Visitor(Some(ClassicalKeyAgreement)),
        Peer::Visitor(Some(Tls12)),
        Peer::Foreign(None),
    ] {
        assert_eq!(
            (peer.ssh_ciphers(), peer.ssh_macs()),
            (policy::SSH.ciphers, policy::SSH.macs),
            "{peer:?}"
        );
    }
    for allowance in policy::Allowance::ALL {
        let peer = Peer::Foreign(Some(allowance));
        assert_eq!(
            peer.ssh_ciphers().split(',').collect::<Vec<_>>(),
            [
                policy::SSH.ciphers,
                "aes128-gcm@openssh.com",
                "aes256-ctr",
                "aes128-ctr"
            ],
            "{allowance:?}"
        );
        assert_eq!(
            peer.ssh_macs().split(',').collect::<Vec<_>>(),
            [policy::SSH.macs, "hmac-sha2-256-etm@openssh.com"],
            "{allowance:?}"
        );
        assert!(
            peer.ssh_macs()
                .split(',')
                .all(|mac| mac.starts_with("hmac-sha2-") && mac.ends_with("-etm@openssh.com")),
            "every MAC over what was sealed, of SHA-2: {}",
            peer.ssh_macs()
        );
    }
}

/// Verifies: D-20261224-1413-3. Technique: partition, every name of the
/// list. Oracle: specification (the foreign signatures' profile).
///
/// What the machine's SSH client takes a foreign server by is a signature
/// someone else made: Ed25519, ECDSA on the foreign signatures' curves
/// alone, and RSA over SHA-2 alone -- never SHA-1's `ssh-rsa` -- each
/// plain and certified.
#[test]
fn a_foreign_ssh_server_is_taken_by_the_foreign_signatures_alone() {
    let curves: Vec<String> = policy::FOREIGN_SIGNATURES
        .curves
        .iter()
        .map(|curve| format!("nistp{}", curve.word().trim_start_matches("P-")))
        .collect();
    let names: Vec<&str> = policy::SSH_FOREIGN_HOST_KEYS.split(',').collect();
    for name in &names {
        let plain = name.trim_end_matches("-cert-v01@openssh.com");
        let plain = plain
            .trim_start_matches("sk-")
            .trim_end_matches("@openssh.com");
        let taken = plain == "ssh-ed25519"
            || plain
                .strip_prefix("ecdsa-sha2-")
                .is_some_and(|curve| curves.iter().any(|named| named == curve))
            || ["rsa-sha2-512", "rsa-sha2-256"].contains(&plain);
        assert!(taken, "{name} is no foreign signature of the policy's");
    }
    for curve in &curves {
        assert!(
            names.contains(&format!("ecdsa-sha2-{curve}").as_str()),
            "{curve} is not taken"
        );
    }
    let certified = names
        .iter()
        .filter(|name| name.ends_with("-cert-v01@openssh.com"))
        .count();
    assert_eq!(certified * 2, names.len(), "each kind plain and certified");
}

#[test]
fn a_held_row_is_held_by_this_crate_alone() {
    // Randomness, the password derivation and the seal are held only if no
    // other crate of the workspace calls OpenSSL for them: what a row of
    // `ci/cryptography-dependents.tsv` does is the rows' to end, and none
    // of them may do this. `atomos-openssl` is the binding that defines
    // these calls, and no crate but this one may depend on it (decision
    // 0261), so it is not searched.
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    let mut found = Vec::new();
    let mut stack = vec![crates];
    while let Some(directory) = stack.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if path.is_dir() {
                if ![
                    "target",
                    "atomos-cryptography",
                    "atomos-openssl",
                    "fixtures",
                ]
                .contains(&name)
                {
                    stack.push(path);
                }
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("a source");
                for call in [
                    "rand_bytes(",
                    "rand_priv_bytes(",
                    "kdf::argon2id(",
                    "aes_256_gcm_siv(",
                ] {
                    if text.contains(call) {
                        found.push(format!("{}: {call}", path.display()));
                    }
                }
            }
        }
    }
    assert_eq!(found, Vec::<String>::new());
}

/// `ci/cryptography-planned.tsv` as the register says it: a row for each
/// planned row of the standard, in the standard's order -- its purpose,
/// its debt's last day and roadmap row, the owner's grant it cites, and
/// why: the items of the plan that bring it there, where the plan has
/// them, and what the row says.
fn planned_list() -> String {
    let mut list = String::from(
        "# @generated by `cargo xtask build golden --package atomos-cryptography --test policy` from\n\
         # crates/atomos-cryptography/src/policy/mod.rs: never edited by hand.\n\
         # The rows of the cryptography standard (decision 0074) the code does not\n\
         # meet yet, each `policy::Status::Planned` with its last day and the\n\
         # roadmap row whose work brings the code there (decision 0279, section 5).\n\
         # What the list gains against its base commit is the lists' rule\n\
         # C-LISTS-2's (CONTRIBUTING, section 10): a row added, a later day or\n\
         # another roadmap row stands only by the owner's grant, which the\n\
         # register's row cites; a row built leaves the register and the list.\n\
         #\n\
         # Exceptions: each row admits code that does not yet do what its row of\n\
         # the standard says, a breach of decision 0074 until its debt ends.\n\
         # kind: exceptions\n\
         # columns:\tpurpose\twhy\n",
    );
    for row in Purpose::ALL.map(Purpose::row) {
        let Status::Planned {
            item,
            until,
            row: ended_by,
            granted,
            ..
        } = row.status
        else {
            continue;
        };
        let granted = granted.map_or_else(String::new, |grant| format!("\tgranted: {grant}"));
        let item = item.unwrap_or("no item of the phase-2 plan");
        writeln!(
            list,
            "{:?}\tuntil: {until}\trow: {ended_by}{granted}\t{item}: {}",
            row.purpose, row.primary
        )
        .expect("a String takes every write");
    }
    list
}

/// Golden copy (STD-UNI-05: one source, its copies generated): the list in
/// `ci/` is what the register says, written again under `ATOMOS_BLESS=1`
/// (`cargo xtask build golden --package atomos-cryptography --test policy`). The oracle is the
/// register itself; the list's rules judge what the list says.
/// Verifies: REQ-CI-788, STD-UNI-05. Technique: differential. Oracle: the
/// register.
#[test]
fn the_planned_rows_are_the_list_the_base_commit_holds_them_by() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../ci/cryptography-planned.tsv"
    );
    atomos_testkit::golden::held(path, planned_list());
}
