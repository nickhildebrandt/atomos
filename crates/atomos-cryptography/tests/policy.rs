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
            Purpose::SshKeyAgreement,
            Purpose::SshCiphersAndMacs,
            Purpose::PppAuthentication,
            Purpose::LongLivedAead,
            Purpose::SealedObjects,
            Purpose::FormatDigest,
            Purpose::Identifiers,
            Purpose::PasswordDerivation,
            Purpose::Randomness,
            Purpose::SecureBoot,
            Purpose::LinkKeyAgreement,
            Purpose::QuicPacketProtection,
            Purpose::ProtocolChecksum,
            Purpose::ForeignSignatures,
        ]
    );
    // What a planned row's code does today is said too, and is not the
    // row's: the TLS client of TLS 1.2, the MAC with no floor for its key.
    for purpose in [
        Purpose::TlsClientKeyAgreement,
        Purpose::TlsVersionsAndSuites,
        Purpose::Mac,
    ] {
        let row = purpose.row();
        let said = (row.primary.to_owned(), Some(row.parameters.to_owned()));
        assert!(
            matches!(row.status, Status::Planned { today: Some(today), .. }
                if (today.primary(), today.parameters()) != said),
            "{purpose:?}"
        );
    }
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
}

/// Verifies: REQ-CRYPTO-4. Technique: partition (the certificates', TLS's
/// and the MAC's profiles). Oracle: specification (each profile says its
/// algorithm and parameters as the standard writes them).
#[test]
fn a_profile_of_certificates_tls_or_a_mac_says_itself_as_the_standard_writes_it() {
    // The internal CA's profile (decision 0346): its algorithm by its key's
    // kind, every kind said, and its lifetimes.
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
    assert_eq!(
        Profile::TlsClient(&policy::TLS_CLIENT).primary(),
        "TLS 1.2 at the least, the groups *X25519MLKEM768:*X25519:secp384r1:secp256r1"
    );
    assert!(matches!(
        Purpose::TlsServerKeyAgreement.row().status,
        Status::Planned {
            today: Some(Profile::TlsServer(_)),
            ..
        }
    ));
    assert_eq!(
        Profile::TlsServer(&policy::TLS_SERVER).primary(),
        "TLS 1.3 alone, the groups SecP384r1MLKEM1024/X25519MLKEM768"
    );
    assert_eq!(
        Profile::TlsServer(&policy::TLS_SERVER)
            .parameters()
            .as_deref(),
        Some(
            "TLS 1.3's suites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; no classical \
             group"
        )
    );
    assert_eq!(
        Profile::Mac(&policy::MAC).parameters().as_deref(),
        Some("a key of any length the protocol gives; compared in constant time; 256-bit tags")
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
    // A MAC is its digest's length.
    let mac = mac::Key::new(&atomos_secret::bytes(b"k")).expect("a key");
    assert_eq!(
        mac.sign(b"m").expect("signed").len(),
        policy::MAC.digest.length()
    );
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
    // The client's groups are the profile's, which every client is told.
    assert_eq!(tls::GROUPS, policy::TLS_CLIENT.groups);
    // The server's profile says the standard's rows, which stay planned --
    // the receiver of pushed versions reads it, the product's other servers
    // not yet: its groups, in its order, and its suites.
    let server = policy::TLS_SERVER;
    assert!(
        Purpose::TlsServerKeyAgreement
            .row()
            .primary
            .contains(&server.groups.replace('/', ":")),
        "{server:?}"
    );
    assert!(
        Purpose::TlsVersionsAndSuites
            .row()
            .parameters
            .starts_with(server.tls13_suites),
        "{server:?}"
    );
    for purpose in [
        Purpose::TlsServerKeyAgreement,
        Purpose::TlsVersionsAndSuites,
    ] {
        assert!(
            matches!(purpose.row().status, Status::Planned { .. }),
            "{purpose:?}"
        );
    }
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
        "# @generated by `cargo xtask bless atomos-cryptography policy` from\n\
         # crates/atomos-cryptography/src/policy.rs: never edited by hand.\n\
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
/// (`cargo xtask bless atomos-cryptography policy`). The oracle is the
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
