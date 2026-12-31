// SPDX-License-Identifier: Apache-2.0

//! The register of key kinds (Q-489, roadmap M4.62), read as a caller reads
//! it: every kind has its one row; every kind lives in one of Q-489's three
//! homes, nowhere at rest, or outside them only by a recorded decision or
//! an open question; every kind's keys are made by its algorithm's one
//! generator, which refuses every other kind; and the manual's table of
//! keys is the register's.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_cryptography::key::{self, Kind, PrivateKey, RsaBits};
use atomos_cryptography::policy::keys::{Algorithm, Home, KeyKind, Place, Rotation};
use atomos_cryptography::policy::{self, Profile, Purpose};
use atomos_cryptography::{random, seal};

/// The words the generator of private keys refuses a kind of another
/// algorithm with.
const NO_SIGNING_KEY: &str = "a kind of key of no signing algorithm is not made as a private key";

/// What [`PrivateKey::made`] says of a Secure Boot kind, whose size is its
/// set's.
const BY_ITS_SET: &str = "a Secure Boot key is of its set's size, and made by its set alone";

/// The words the generator of private keys refuses a kind derived from
/// another's, or a program's, with.
const UNMADE: &str = "a kind of key derived from another, or made by a program that holds it, \
                      is not made by atomos's generators";

#[test]
fn every_kind_has_its_one_row_and_its_one_word() {
    // Verifies: Q-489 ("a register of every key kind").
    // Class: C.
    // Technique: property over every kind (oracle: one word, one sense:
    // no two kinds share a word or a row's words, and each says where it
    // is kept, how it ends and what its loss asks).
    let words: BTreeSet<&str> = KeyKind::ALL.into_iter().map(KeyKind::word).collect();
    assert_eq!(words.len(), KeyKind::ALL.len());
    let said: BTreeSet<&str> = KeyKind::ALL
        .into_iter()
        .map(|kind| kind.row().what)
        .collect();
    assert_eq!(said.len(), KeyKind::ALL.len());
    for kind in KeyKind::ALL {
        let row = kind.row();
        for text in [row.what, row.revocation, row.loss] {
            assert!(!text.is_empty(), "{kind:?}");
        }
        assert!(!row.kept.is_empty(), "{kind:?}");
    }
}

#[test]
fn each_kind_lives_in_one_of_the_three_homes_or_outside_them_by_a_decision_or_a_question() {
    // Verifies: Q-489 ("private keys live in three places only -- people,
    // the vault in the project, a machine's TPM"), as amended 2026-12-20
    // (R-23: the Secure Boot db and PCR policy signing keys stay where the
    // build signs until L2 holds on real firmware).
    // Class: S. A private key at rest outside the three homes is exactly
    // what Q-489 forbids; the register states each kind's home as data, so
    // that a kind outside them is a recorded exception or an open question
    // of the owner's by name, never a silent one.
    // Technique: partition of the kinds by home (oracle: Q-489 and R-23's
    // own words).
    let mut excepted = Vec::new();
    let mut undecided = Vec::new();
    for kind in KeyKind::ALL {
        match kind.row().home {
            home if home.is_one_of_the_three_or_none() => {}
            Home::Excepted { decision, until } => {
                assert_eq!(decision, "Q-489 as amended 2026-12-20 (R-23)", "{kind:?}");
                assert_eq!(until, "L2 holds on real firmware", "{kind:?}");
                excepted.push(kind);
            }
            Home::Undecided { question } => {
                assert!(!question.is_empty(), "{kind:?}");
                undecided.push(kind);
            }
            home => panic!("{kind:?} lives in {home}"),
        }
    }
    assert_eq!(excepted, [KeyKind::SecureBootDb, KeyKind::PcrPolicy]);
    assert_eq!(
        undecided,
        [
            KeyKind::RuntimeVault,
            KeyKind::PairMember,
            KeyKind::WireGuardAccess,
            KeyKind::AccountSsh
        ]
    );
    for home in [Home::Person, Home::Vault, Home::Tpm, Home::Memory] {
        assert!(home.is_one_of_the_three_or_none(), "{home}");
    }
}

#[test]
fn a_kind_kept_outside_its_home_today_names_what_brings_it_home() {
    // Verifies: Q-489 and M4.62 ("one row per key kind ... an exception's
    // end").
    // Class: S. A key that is not yet where Q-489 puts it is so only with
    // the decision and the roadmap row that move it, and a copy of it
    // outside its home only by a decision of its own.
    // Technique: property over every kind (oracle: `Home::holds`, the
    // places each home is; `Place::copied_by`, the decisions that keep a
    // copy).
    let mut copied = Vec::new();
    for kind in KeyKind::ALL {
        let row = kind.row();
        for copy in row.copies {
            assert!(copy.copied_by().is_some(), "{kind:?}: {copy}");
            copied.push(kind);
        }
        let at_home = row.kept.iter().all(|place| row.home.holds(*place));
        match row.home {
            Home::Excepted { .. } | Home::Undecided { .. } => {
                assert!(!at_home, "{kind:?}");
                assert_eq!(row.moving, None, "{kind:?}");
            }
            _ => {
                assert_eq!(at_home, row.moving.is_none(), "{kind:?}: {:?}", row.moving);
                if let Some(moving) = row.moving {
                    assert!(roadmap_row(moving).is_some(), "{kind:?}: {moving}");
                }
            }
        }
    }
    assert_eq!(
        copied,
        [
            KeyKind::MachineVault,
            KeyKind::MachineVault,
            KeyKind::DeviceUnlock,
            KeyKind::ClusterAuthority,
            KeyKind::ClusterServiceAccount,
            KeyKind::ClusterToken
        ]
    );
    // Each home holds exactly its places; a copy is kept by a decision in
    // three places alone.
    let every = [
        Place::ProjectVault,
        Place::Compartment,
        Place::SigningCompartment,
        Place::MachineVault,
        Place::RuntimeVault,
        Place::PoolProperty,
        Place::KeysDirectory,
        Place::AdministratorFile,
        Place::Paper,
        Place::PersonHome,
        Place::TpmSealed,
        Place::TpmWrapped,
        Place::Memory,
        Place::Escrow,
        Place::MasterWrap,
    ];
    for place in every {
        let by = match place {
            Place::Escrow | Place::MasterWrap => Some("decision 0258"),
            Place::MachineVault => Some("roadmap M4.58"),
            _ => None,
        };
        assert_eq!(place.copied_by(), by, "{place}");
    }
    for (home, held) in [
        (
            Home::Person,
            &[Place::AdministratorFile, Place::Paper, Place::PersonHome][..],
        ),
        (
            Home::Vault,
            &[
                Place::ProjectVault,
                Place::Compartment,
                Place::SigningCompartment,
            ][..],
        ),
        (Home::Tpm, &[Place::TpmSealed, Place::TpmWrapped][..]),
        (Home::Memory, &[Place::Memory][..]),
        (Home::Undecided { question: "q" }, &[][..]),
    ] {
        for place in every {
            assert_eq!(home.holds(place), held.contains(&place), "{home}, {place}");
        }
    }
}

#[test]
fn a_kind_s_algorithm_is_its_purpose_s_and_no_other() {
    // Verifies: decision 0074 (the standard as data) and archreview-r11's
    // addendum: a kind names a purpose, never an algorithm of its own.
    // Class: C.
    // Technique: property over every kind, and partition of the purposes
    // (oracle: the purpose's row's held or today's profile).
    for kind in KeyKind::ALL {
        let algorithm = kind.algorithm();
        assert!(algorithm.is_some(), "{kind:?}");
        assert_eq!(algorithm, kind.row().purpose.algorithm(), "{kind:?}");
    }
    assert_eq!(
        KeyKind::InternalRoot.algorithm(),
        Some(Algorithm::Key(policy::INTERNAL_CERTIFICATES.key))
    );
    assert_eq!(
        KeyKind::ProjectVault.algorithm(),
        Some(Algorithm::Symmetric(policy::SEAL.aead.key()))
    );
    assert_eq!(
        KeyKind::PcrPolicy.algorithm(),
        Some(Algorithm::Key(Kind::Rsa(RsaBits::B2048)))
    );
    assert_eq!(KeyKind::WireGuardLink.algorithm(), Some(Algorithm::X25519));
    // A Secure Boot key is of its set's size (crypto-policy section 3.6);
    // a test run's own is always the `rsa-4096` set's, and its row says so,
    // as the algorithm its purpose names lists every set's size.
    for kind in [
        KeyKind::SecureBootPlatform,
        KeyKind::SecureBootKeyExchange,
        KeyKind::SecureBootDb,
        KeyKind::SecureBootTestRun,
    ] {
        assert_eq!(kind.algorithm(), Some(Algorithm::SecureBoot), "{kind:?}");
    }
    assert!(
        KeyKind::SecureBootTestRun
            .row()
            .what
            .ends_with("always of the `rsa-4096` set's size")
    );
    assert_eq!(
        KeyKind::JournalAnchor.algorithm(),
        Some(Algorithm::Delegated(Purpose::Tpm.row().primary))
    );
    assert_eq!(
        KeyKind::TestWorld.algorithm(),
        Some(Algorithm::Key(Kind::Ed25519))
    );
    // A MAC's key is the register's: 256 random bits.
    assert_eq!(
        KeyKind::QuicReset.algorithm(),
        Some(Algorithm::Symmetric(atomos_secret::KEY))
    );
    // A purpose no generator makes a key for has none: planned with
    // nothing today, unbuilt, or of a profile that is no key's.
    for purpose in [Purpose::KeyWrapping, Purpose::Radius] {
        assert_eq!(purpose.algorithm(), None, "{purpose:?}");
    }
    for profile in [
        Profile::Password(&policy::PASSWORD),
        Profile::KeyDerivation(&policy::KEY_DERIVATION),
        Profile::Digest(policy::Digest::Sha256),
        Profile::Randomness,
        Profile::TlsClients,
        Profile::TlsServers,
        Profile::TlsVersions,
        Profile::Chap,
    ] {
        assert_eq!(profile.algorithm(), None, "{profile:?}");
    }
}

/// The kinds of `algorithm`, among every kind.
fn of(wanted: fn(Algorithm) -> bool) -> Vec<KeyKind> {
    KeyKind::ALL
        .into_iter()
        .filter(|kind| kind.is_made() && kind.algorithm().is_some_and(wanted))
        .collect()
}

/// The roadmap row `text` names, `M<milestone>.<row>` after the word
/// "roadmap", where it names one.
fn roadmap_row(text: &str) -> Option<&str> {
    let (_, after) = text.split_once("roadmap M")?;
    let row = after
        .split(|character: char| !(character.is_ascii_digit() || character == '.'))
        .next()?
        .trim_end_matches('.');
    let (milestone, number) = row.split_once('.')?;
    (milestone.parse::<u32>().is_ok() && number.parse::<u32>().is_ok()).then(|| &after[..row.len()])
}

#[test]
fn a_signing_kind_s_key_is_made_of_its_algorithm_and_reads_back_as_itself() {
    // Verifies: M4.62 by construction: a key is made by its kind alone,
    // and the key a kind makes is of the kind's algorithm and is kept and
    // read back by its form, PKCS #8.
    // Class: P.
    // Technique: property over every signing kind (oracle: the kind's
    // algorithm; the public half read back from the kept form is the made
    // key's; a signature verifies under it).
    let kinds = of(|algorithm| matches!(algorithm, Algorithm::Key(_)));
    assert!(kinds.len() > 20, "{kinds:?}");
    for kind in kinds {
        let Some(Algorithm::Key(algorithm)) = kind.algorithm() else {
            panic!("{kind:?}");
        };
        let made = PrivateKey::made(kind).expect("made");
        assert_eq!(made.kind(), Some(algorithm), "{kind:?}");
        let kept = made.pem().expect("written");
        let read = PrivateKey::read_pem(kept.expose_secret().as_bytes()).expect("read");
        let public = made.public().expect("public");
        assert!(public.is_public_half_of(&read), "{kind:?}");
        let signed = read.sign(b"what the kind signs").expect("signed");
        assert!(public.verify(b"what the kind signs", &signed), "{kind:?}");
    }
}

#[test]
fn an_agreeing_kind_s_key_is_a_clamped_x25519_scalar_never_made_twice() {
    // Verifies: M4.62 by construction, for the X25519 kinds (WireGuard).
    // Class: P.
    // Technique: property over every X25519 kind (oracle: RFC 7748,
    // section 5: a scalar's lowest three bits clear, its highest clear and
    // the one below it set; a public key of it exists).
    let kinds = of(|algorithm| algorithm == Algorithm::X25519);
    assert_eq!(
        kinds,
        [
            KeyKind::WireGuardAccess,
            KeyKind::WireGuardLink,
            KeyKind::WireGuardPeer
        ]
    );
    for kind in kinds {
        let made = key::x25519_made(kind).expect("made");
        let scalar = made.expose_secret();
        assert_eq!(scalar[0] & 7, 0, "{kind:?}");
        assert_eq!(scalar[31] & 0xc0, 0x40, "{kind:?}");
        assert!(key::x25519_public(scalar).is_ok(), "{kind:?}");
        let again = key::x25519_made(kind).expect("made");
        assert_ne!(again.expose_secret(), scalar, "{kind:?}");
    }
}

#[test]
fn a_symmetric_kind_s_key_seals_and_opens_what_it_is_for() {
    // Verifies: M4.62 by construction, for the symmetric kinds.
    // Class: P.
    // Technique: property over every symmetric kind (oracle: the seal
    // made under the key opens under it, RFC 8452).
    let kinds = of(|algorithm| algorithm == Algorithm::Symmetric(atomos_secret::KEY));
    assert_eq!(
        kinds.len(),
        of(|algorithm| matches!(algorithm, Algorithm::Symmetric(_))).len()
    );
    assert!(kinds.contains(&KeyKind::ProjectVault), "{kinds:?}");
    assert!(!kinds.contains(&KeyKind::Pool), "{kinds:?}");
    for kind in kinds {
        let made = random::key(kind).expect("made");
        let sealed = seal::seal(&made, b"plain", kind.word().as_bytes()).expect("sealed");
        let opened = seal::unseal(&made, &sealed, kind.word().as_bytes()).expect("opened");
        assert_eq!(opened.expose_secret(), b"plain", "{kind:?}");
    }
}

#[test]
fn each_generator_refuses_a_kind_of_another_algorithm_by_the_policy_s_words() {
    // Verifies: M4.62 by construction: no generator makes a key of a kind
    // whose algorithm is another's, nor of a kind the register derives
    // from another or has a program make (the review's finding 2: a pool's
    // key made at random would no longer open its pool).
    // Class: C.
    // Technique: partition of every kind by origin and by algorithm,
    // crossed with the three generators (oracle: the register's origin and
    // algorithm of the kind).
    let mut unmade = Vec::new();
    for kind in KeyKind::ALL {
        let algorithm = kind.algorithm();
        let signing = PrivateKey::made(kind)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error));
        let agreeing = key::x25519_made(kind)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error));
        let symmetric = random::key(kind)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error));
        if !kind.is_made() {
            let origin = format!(
                "{kind} is not made by atomos's generators: the register says it is {}",
                kind.row().origin
            );
            assert_eq!(signing, Err(UNMADE.to_owned()), "{kind:?}");
            assert_eq!(agreeing, Err(origin.clone()), "{kind:?}");
            assert_eq!(symmetric, Err(origin), "{kind:?}");
            unmade.push(kind);
            continue;
        }
        for (made, its, refused) in [
            (
                signing,
                matches!(algorithm, Some(Algorithm::Key(_))),
                if algorithm == Some(Algorithm::SecureBoot) {
                    BY_ITS_SET
                } else {
                    NO_SIGNING_KEY
                }
                .to_owned(),
            ),
            (
                agreeing,
                algorithm == Some(Algorithm::X25519),
                format!("{kind} is not made as an X25519 key"),
            ),
            (
                symmetric,
                matches!(algorithm, Some(Algorithm::Symmetric(_))),
                format!("{kind} is not made as a symmetric key"),
            ),
        ] {
            match made {
                Ok(()) => assert!(its, "{kind:?}"),
                Err(why) => {
                    assert!(!its, "{kind:?}: {why}");
                    assert_eq!(why, refused, "{kind:?}");
                }
            }
        }
    }
    assert_eq!(
        unmade,
        [
            KeyKind::Recovery,
            KeyKind::DeviceUnlock,
            KeyKind::RuntimeVaultOpening,
            KeyKind::Pool,
            KeyKind::EarlyDatasets,
            KeyKind::SshHost,
            KeyKind::JournalAnchor
        ]
    );
}

#[test]
fn the_register_s_words_say_each_value() {
    // Verifies: the register as a person reads it (the manual's table).
    // Class: P.
    // Technique: specification-based, one value of each variant (oracle:
    // the words the table is written with).
    assert_eq!(
        Algorithm::Key(Kind::Rsa(RsaBits::B2048)).to_string(),
        "RSA-2048, PKCS#1 v1.5 over SHA-256"
    );
    assert_eq!(Algorithm::Key(Kind::Ed25519).to_string(), "Ed25519");
    assert_eq!(
        Algorithm::Key(Kind::EcdsaP384).to_string(),
        "ECDSA P-384 with SHA-384"
    );
    assert_eq!(Algorithm::X25519.to_string(), "X25519");
    assert_eq!(Algorithm::Symmetric(32).to_string(), "256 random bits");
    assert_eq!(Algorithm::Delegated("as made").to_string(), "as made");
    assert_eq!(
        Algorithm::SecureBoot.to_string(),
        "RSA of its set's size: 4096, 3072 or 2048"
    );
    assert_eq!(
        Rotation::Never("as long as it").to_string(),
        "as long as it"
    );
    assert_eq!(
        Home::Excepted {
            decision: "a decision",
            until: "its end"
        }
        .to_string(),
        "excepted by a decision, until its end"
    );
    assert_eq!(
        Rotation::Command {
            words: "key rotate backup",
            given: "`--of` its entry"
        }
        .to_string(),
        "`atomos key rotate backup` `--of` its entry"
    );
    assert_eq!(policy::keys::Lifetime::Years(2).to_string(), "2 years");
    assert_eq!(
        policy::keys::Lifetime::Years(policy::keys::ADMINISTRATOR_YEARS).to_string(),
        "1 year"
    );
    // The profiles a kind's algorithm comes from say themselves as the
    // standard writes them.
    assert_eq!(Profile::X25519.primary(), "X25519");
    assert_eq!(Profile::X25519.parameters(), None);
    assert_eq!(Profile::RawKey(32).primary(), "256 random bits");
    assert_eq!(Profile::RawKey(32).parameters(), None);
    assert_eq!(
        Profile::RawKey(32).algorithm(),
        Some(Algorithm::Symmetric(32)),
        "a raw key is a symmetric one of its length"
    );
    assert_eq!(
        Profile::Key(Kind::Rsa(RsaBits::B3072))
            .parameters()
            .as_deref(),
        Some("exponent 65537")
    );
    assert_eq!(Profile::Key(Kind::Ed25519).parameters(), None);
}

#[test]
fn a_secure_boot_key_is_made_of_its_set_s_size_and_no_other_kind_is_made_so() {
    // Verifies: REQ-SIGN-59 (crypto-policy section 3.6; D-20261225-0925):
    // the size of a Secure Boot key is its set's, and an RSA key of a
    // set's size is made for the Secure Boot purpose alone.
    // Class: C.
    // Technique: property over every kind crossed with every set (oracle:
    // the set's size, `SecureBootSet::bits`).
    use atomos_cryptography::policy::SecureBootSet;
    let mut made = Vec::new();
    for kind in KeyKind::ALL {
        for set in SecureBootSet::ALL {
            match PrivateKey::made_for_secure_boot(kind, set) {
                Ok(key) => {
                    assert_eq!(key.kind(), Some(Kind::Rsa(set.bits())), "{kind:?} {set}");
                    made.push((kind, set));
                }
                Err(error) => assert_ne!(
                    kind.algorithm(),
                    Some(Algorithm::SecureBoot),
                    "{kind:?} {set}: {}",
                    atomos_error::said(&error)
                ),
            }
        }
    }
    let kinds: BTreeSet<KeyKind> = made.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            KeyKind::SecureBootPlatform,
            KeyKind::SecureBootKeyExchange,
            KeyKind::SecureBootDb,
            KeyKind::SecureBootTestRun,
        ])
    );
    assert_eq!(made.len(), kinds.len() * SecureBootSet::ALL.len());
    // Each set's word reads back as the set, and each size is one set's.
    for set in SecureBootSet::ALL {
        assert_eq!(SecureBootSet::read(set.word()), Some(set));
        assert_eq!(SecureBootSet::of(set.bits()), set);
        assert_eq!(set.to_string(), set.word());
    }
    assert_eq!(
        SecureBootSet::ALL.map(SecureBootSet::word),
        ["rsa-4096", "rsa-3072", "rsa-2048"]
    );
    assert_eq!(SecureBootSet::read("rsa-1024"), None);
}

/// The manual's table of every kind of key: one row each, in the
/// register's order.
fn table() -> String {
    let mut out = String::from(
        "| Key | Whose | Does | Algorithm | Home | Kept today | Lives | Made anew | Revoked | \
         When lost |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for kind in KeyKind::ALL {
        let row = kind.row();
        let mut kept = row
            .kept
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        for copy in row.copies {
            let by = copy.copied_by().unwrap_or_default();
            let _ = write!(kept, "; a copy {copy} ({by})");
        }
        if let Some(moving) = row.moving {
            let _ = write!(kept, "; moves: {moving}");
        }
        let algorithm = kind
            .algorithm()
            .map_or_else(String::new, |algorithm| algorithm.to_string());
        let _ = writeln!(
            out,
            "| {} (`{}`) | {} | {} | {algorithm} | {} | {kept} | {} | {}; {} | {} | {} |",
            row.what,
            kind.word(),
            row.holder,
            row.class,
            row.home,
            row.lifetime,
            row.rotation,
            row.origin,
            row.revocation,
            row.loss,
        );
    }
    out
}

#[test]
fn the_manual_s_table_of_keys_is_the_register() {
    // Verifies: M4.62 ("the manual's trust page generated from it").
    // Class: C.
    // Technique: golden comparison (oracle: the register, rendered by
    // `table` above).
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/concepts/trust-and-keys.md");
    let said = std::fs::read_to_string(&page).expect("the manual's page on trust and keys");
    let header = "| Key | Whose | Does |";
    let start = said.find(header).expect("the page holds the table of keys");
    let end = said[start..]
        .find("\n\n")
        .map_or(said.len(), |blank| start + blank + 1);
    let generated = table();
    // The page as it would be with the register's table, held to the page
    // by the one compare-or-bless.
    atomos_testkit::golden::held(
        &page,
        format!("{}{generated}{}", &said[..start], &said[end..]),
    );
}

#[test]
fn a_kind_made_anew_later_names_the_roadmap_row_that_brings_it() {
    // Verifies: M4.62 ("rotation command") with `Rotation::Planned`'s own
    // rule: a rotation not yet built names the roadmap row that builds it.
    // Class: C.
    // Technique: property over every kind (oracle: a roadmap row's name,
    // `M<milestone>.<row>`).
    let mut planned = Vec::new();
    for kind in KeyKind::ALL {
        if let Rotation::Planned(how) = kind.row().rotation {
            assert!(roadmap_row(how).is_some(), "{kind:?}: {how}");
            planned.push(kind);
        }
    }
    assert_eq!(
        planned,
        [
            KeyKind::ClusterAuthority,
            KeyKind::ClusterServiceAccount,
            KeyKind::ClusterToken,
            KeyKind::BackupKey,
            KeyKind::SecureBootPlatform,
            KeyKind::SecureBootKeyExchange,
            KeyKind::SecureBootDb,
            KeyKind::PcrPolicy,
            KeyKind::SecretService
        ]
    );
    // What a row's name is, said by its boundaries.
    for (text, row) in [
        ("by roadmap M4.27", Some("4.27")),
        ("(roadmap M4.209, a block)", Some("4.209")),
        ("roadmap M18.13.", Some("18.13")),
        ("no roadmap row carries it yet", None),
        ("roadmap M4", None),
        ("M4.58 alone", None),
    ] {
        assert_eq!(roadmap_row(text), row, "{text}");
    }
}
