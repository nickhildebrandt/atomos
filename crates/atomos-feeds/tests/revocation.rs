// SPDX-License-Identifier: Apache-2.0

//! A program's signed collections taken as a row of the form every
//! program's data takes (`atomos_feeds::data`, the kind
//! `Kind::Changeset`): Mozilla's OneCRL and CRLite, as the machine's
//! revocation list is written of them (`atomos_feeds::data::mozilla`,
//! `atomos_feeds::data::signed`). Every changeset is the tests' own,
//! signed as Mozilla signs one by a signer of the tests' own under a root
//! of their own, made as the tests run (`Signer::shared`), whose filters are
//! a CRLite filter in Mozilla's encoding 3 that clubcard-crlite 0.6.2
//! wrote of the tests' own certificates (`filter.bin`, a copy of
//! atomos-revocation's `tests/fixtures/crlite/filter.bin`): no file of
//! Mozilla's, whose terms for the data are not known (record 0428 point
//! 2).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use atomos_cryptography::content_signature::Root;
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::tls::revocation::{
    Authority, Certificate, Checked, Description, Digest, Judgement, Moment, Reason, Revocation,
    Unchecked, Verdict,
};
use atomos_feeds::data::catalogue::{self, Kind, Program, Row, Taken};
use atomos_feeds::data::mozilla::{self, Unchained, Uncompiled};
use atomos_feeds::data::run::{self, Context, Origin};
use atomos_feeds::data::set;
use atomos_feeds::data::signed::{self, Signed};
use atomos_feeds::remote_settings::{
    self, CERT_REVOCATIONS, Collection, ONECRL, Unmatched, Verified,
};
use atomos_https::Client;
use atomos_json::{Value, json};
use atomos_revocation::list::List;
use atomos_testkit::published::{Document, Published};

/// The moment the tests' own changesets are judged at: 2026-12-29 12:00
/// UTC, while the tests' signer is valid (2026 to 2036).
const NOW: u64 = 1_798_545_600;

/// `name` of the fixtures in `directory`, held to its SHA-256 as it was kept.
fn pinned_fixture(directory: &str, name: &str, pin: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/{directory}/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let bytes = std::fs::read(&path).expect("the fixture is there");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        pin,
        "{path} is not the file kept"
    );
    bytes
}

/// The moment `seconds` since 1970.
fn moment(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The tests' own signer: its chain, PEM as an `x5u` serves it, its key
/// and its root.
struct Signer {
    /// The chain.
    chain: Vec<u8>,
    /// The key.
    key: PrivateKey,
    /// The root.
    root: Root,
}

/// The address the tests' changesets name their signer's chain at.
const X5U: &str = "https://content-signature-2.cdn.mozilla.net/g/chains/test/onecrl.content-signature.mozilla.org-2036-01-01-00-00-00.chain";

/// The first moment of every certificate of the tests' signer, 2026-01-01,
/// and its last, 2036-01-01, as the `openssl` command writes them.
const VALID: [&str; 2] = ["20260101000000Z", "20360101000000Z"];

impl Signer {
    /// A signer of the test's own, made as it runs, as Mozilla's autograph
    /// signs Remote Settings' collections: a root (ECDSA P-384, an
    /// authority), an intermediate below it and the signer below that,
    /// `id-kp-codeSigning` in the signer's and the intermediate's extended
    /// key usage and the name `onecrl.content-signature.mozilla.org` -- the
    /// signer of OneCRL's and CRLite's collections -- in the signer's
    /// subjectAltName, each valid from 2026-01-01 to 2036-01-01. Its keys
    /// are atomos-cryptography's, made anew each time and kept nowhere; the
    /// root is issued by it, the intermediate and the signer by the
    /// `openssl` command, as atomos-cryptography issues no certificate for
    /// code signing.
    fn made() -> Self {
        use atomos_cryptography::key::Kind;
        use atomos_cryptography::policy::keys::KeyKind;

        let key = || PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
        let (root_key, middle_key, key) = (key(), key(), key());
        let directory = tempfile::tempdir().expect("a directory");
        let write = |name: &str, text: &str| {
            std::fs::write(directory.path().join(name), text).expect("written");
        };
        let public = |key: &PrivateKey| key.public().expect("public").pem().expect("PEM");
        write("root.key", root_key.pem().expect("PEM").expose_secret());
        write(
            "root.cnf",
            "basicConstraints=critical,CA:TRUE,pathlen:1\n\
             keyUsage=critical,keyCertSign,cRLSign\n",
        );
        write("middle.key", middle_key.pem().expect("PEM").expose_secret());
        write("middle.pub", &public(&middle_key));
        write("signer.pub", &public(&key));
        write(
            "middle.cnf",
            "basicConstraints=critical,CA:TRUE,pathlen:0\n\
             keyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=codeSigning\n",
        );
        write(
            "signer.cnf",
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
             extendedKeyUsage=codeSigning\n\
             subjectAltName=DNS:onecrl.content-signature.mozilla.org\n",
        );
        // Made by `issuer`'s key over `name`'s, or, where it names none,
        // by `name`'s own.
        let made = |subject: &str, issuer: &str, serial: &str, name: &str| {
            let signed_by: Vec<String> = if issuer.is_empty() {
                vec!["-key".into(), format!("{name}.key")]
            } else {
                vec![
                    "-force_pubkey".into(),
                    format!("{name}.pub"),
                    "-CA".into(),
                    format!("{issuer}.pem"),
                    "-CAkey".into(),
                    format!("{issuer}.key"),
                ]
            };
            let done = atomos_testkit::run::command("openssl")
                .args(["x509", "-new"])
                .args(&signed_by)
                .args([
                    "-subj",
                    subject,
                    "-set_serial",
                    serial,
                    "-not_before",
                    VALID[0],
                    "-not_after",
                    VALID[1],
                    "-extfile",
                    &format!("{name}.cnf"),
                    "-sha384",
                    "-out",
                    &format!("{name}.pem"),
                ])
                .current_dir(directory.path())
                .output()
                .expect("openssl runs");
            assert!(
                done.status.success(),
                "openssl x509 of {name}: {}",
                String::from_utf8_lossy(&done.stderr)
            );
            std::fs::read(directory.path().join(format!("{name}.pem"))).expect("made")
        };
        // The root, signed by its own key: as the others, by the `openssl`
        // command, as a certificate of no profile of atomos-pki's is issued
        // by no encoder of atomos's (decision 0346).
        let root = made("/CN=a test root of content signatures", "", "1", "root");
        let middle = made(
            "/CN=a test intermediate of content signatures",
            "root",
            "2",
            "middle",
        );
        let signer = made(
            "/CN=onecrl.content-signature.mozilla.org",
            "middle",
            "3",
            "signer",
        );
        Self {
            chain: [signer, middle].concat(),
            key,
            root: Root::read_pem(&root).expect("the root"),
        }
    }

    /// The tests' one signer, made as the first test asks for it: what one
    /// test signs as the router's upstream, the machine it serves holds to
    /// the same root.
    fn shared() -> &'static Self {
        static SIGNER: OnceLock<Signer> = OnceLock::new();
        SIGNER.get_or_init(Self::made)
    }

    /// A changeset of `collection` at `timestamp` of `records`, signed as
    /// autograph signs one: its text as served.
    fn signed(&self, collection: &Collection, timestamp: u64, records: &Value) -> Vec<u8> {
        let unsigned = |signature: &str| {
            atomos_json::to_vec(&json!({
                "timestamp": timestamp,
                "metadata": {"signatures": [{"x5u": X5U, "signature": signature, "mode": "p384ecdsa"}]},
                "changes": records,
            }))
            .expect("written")
        };
        let text = remote_settings::read(&unsigned("AAAA"))
            .expect("a changeset")
            .signed(collection)
            .expect("its text");
        let message = [
            atomos_cryptography::content_signature::PREFIX,
            text.as_bytes(),
        ]
        .concat();
        let der = self.key.sign(&message).expect("signed");
        unsigned(&atomos_cryptography::base64::encode_url(&raw(&der)))
    }

    /// `changeset`, read and verified at [`NOW`], the changeset held of the
    /// moment `held`.
    fn verified(
        &self,
        changeset: &[u8],
        collection: &Collection,
        held: Option<u64>,
    ) -> Result<Verified, remote_settings::Untaken> {
        remote_settings::verify(
            remote_settings::read(changeset).expect("a changeset"),
            collection,
            &BTreeMap::from([(X5U.to_owned(), self.chain.clone())]),
            &self.root,
            held,
            moment(NOW),
            &Checked::Not(Unchecked::TestAuthority),
        )
    }
}

/// An ECDSA signature's DER, `SEQUENCE { INTEGER r, INTEGER s }`, as the
/// 96 bytes of `r` and `s` on P-384 autograph writes.
fn raw(der: &[u8]) -> Vec<u8> {
    let integer = |at: usize| {
        assert_eq!(der[at], 2, "an INTEGER");
        let length = usize::from(der[at + 1]);
        let value = &der[at + 2..at + 2 + length];
        let value = &value[value.iter().take_while(|byte| **byte == 0).count()..];
        let mut padded = vec![0; 48 - value.len()];
        padded.extend_from_slice(value);
        (padded, at + 2 + length)
    };
    assert_eq!(der[0], 0x30, "a SEQUENCE");
    let start = if der[1] & 0x80 == 0 { 2 } else { 3 };
    let (mut r, next) = integer(start);
    let (s, _) = integer(next);
    r.extend(s);
    r
}

/// The CRLite filter of the fixtures.
fn filter() -> Vec<u8> {
    pinned_fixture(
        "revocation",
        "filter.bin",
        "a0cde1edb614c5623a69a9b8629404876d6f369bcfcbe0e3ea66e6bfaeec77d9",
    )
}

/// A record of CRLite's: `id` of `channel`, a delta of `parent` where it
/// has one, of the moment `effective`, its attachment `bytes`.
fn filter_record(
    id: &str,
    channel: &str,
    parent: Option<&str>,
    effective: u64,
    bytes: &[u8],
) -> Value {
    let mut record = json!({
        "id": id,
        "last_modified": effective,
        "channel": channel,
        "incremental": parent.is_some(),
        "effectiveTimestamp": effective,
        "attachment": {
            "location": format!("security-state-staging/cert-revocations/{id}.filter"),
            "hash": atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
            "size": bytes.len(),
        },
    });
    if let (Some(parent), Some(members)) = (parent, record.as_object_mut()) {
        members.insert("parent".to_owned(), json!(parent));
    }
    record
}

/// The ids of the filters taken of `changeset`.
fn ids(changeset: &Verified) -> Result<Vec<String>, Unchained> {
    Ok(mozilla::filters(changeset)?
        .iter()
        .map(|filter| filter.record.id().to_owned())
        .collect())
}

/// Verifies: REQ-REVOCATION-16. Technique: decision-table. Oracle: specification.
/// A changeset holding no full filter of the channel, a filter of it that
/// does not say what it is, two full filters of one moment, and two deltas
/// of one parent are refused, each said; a delta whose chain does not
/// reach the newest full filter, and a filter of another channel, are not
/// taken; a channel's newest full filter wins over an older one.
#[test]
fn a_chain_of_filters_is_taken_only_as_firefox_chains_it() {
    let signer = Signer::shared();
    let bytes = filter();
    let taken = |records: Value| {
        let changeset = signer.signed(&CERT_REVOCATIONS, NOW * 1000, &records);
        ids(&signer
            .verified(&changeset, &CERT_REVOCATIONS, None)
            .expect("signed"))
    };
    assert_eq!(
        taken(json!([filter_record("c", "compat", None, 1, &bytes)])),
        Err(Unchained::NoFull)
    );
    assert_eq!(
        taken(json!([
            filter_record("old", "default", None, 1, &bytes),
            filter_record("new", "default", None, 2, &bytes),
            filter_record("of-old", "default", Some("old"), 3, &bytes),
            filter_record("of-new", "default", Some("new"), 3, &bytes),
            filter_record("orphan", "default", Some("gone"), 4, &bytes),
            filter_record("of-of-new", "default", Some("of-new"), 5, &bytes),
            filter_record("compat", "compat", Some("of-of-new"), 6, &bytes),
        ])),
        Ok(vec![
            "new".to_owned(),
            "of-new".to_owned(),
            "of-of-new".to_owned()
        ])
    );
    assert_eq!(
        taken(json!([
            filter_record("a", "default", None, 1, &bytes),
            filter_record("b", "default", None, 1, &bytes),
        ])),
        Err(Unchained::Fork {
            first: "a".to_owned(),
            second: "b".to_owned(),
            after: "the moment 1".to_owned(),
        })
    );
    assert_eq!(
        taken(json!([
            filter_record("a", "default", None, 1, &bytes),
            filter_record("b", "default", Some("a"), 2, &bytes),
            filter_record("c", "default", Some("a"), 3, &bytes),
        ])),
        Err(Unchained::Fork {
            first: "b".to_owned(),
            second: "c".to_owned(),
            after: "the record \"a\"".to_owned(),
        })
    );
    for (member, said) in [
        ("incremental", "whether it is incremental"),
        ("effectiveTimestamp", "its effective moment"),
        ("parent", "its parent"),
        ("attachment", "its attachment"),
    ] {
        let mut record = filter_record("d", "default", Some("a"), 2, &bytes);
        record.as_object_mut().expect("an object").remove(member);
        assert_eq!(
            taken(json!([
                filter_record("a", "default", None, 1, &bytes),
                record
            ])),
            Err(Unchained::Member {
                id: "d".to_owned(),
                member: said,
            })
        );
    }
    assert_eq!(
        Unchained::Member {
            id: "d".to_owned(),
            member: "its parent"
        }
        .to_string(),
        "CRLite's record \"d\" of the channel \"default\" does not say its parent as Firefox reads it"
    );
}

/// Verifies: REQ-REVOCATION-16, REQ-REVOCATION-11. Technique: scenario, partition. Oracle: specification.
/// The list written of two changesets taken reads back: their two signed
/// moments, OneCRL's entries by issuer and serial and by subject and key
/// found by the reader as a certificate's digests are, the entries not
/// enabled and the entries that do not read passed over and counted, and
/// the chained filters asked in order.
#[test]
fn the_list_of_two_changesets_taken_is_the_list_every_program_reads() {
    let signer = Signer::shared();
    let bytes = filter();
    let base64 = atomos_cryptography::base64::encode;
    let issuer = b"an issuer's DER Name".to_vec();
    let serial = vec![0x01, 0x02, 0x03];
    let subject = b"a subject's DER Name".to_vec();
    let key = [7u8; 32];
    let onecrl = signer.signed(
        &ONECRL,
        1_798_000_000_000,
        &json!([
            {"id": "a", "last_modified": 1, "issuerName": base64(&issuer), "serialNumber": base64(&serial), "enabled": true},
            {"id": "b", "last_modified": 1, "subject": base64(&subject), "pubKeyHash": base64(&key)},
            {"id": "c", "last_modified": 1, "issuerName": base64(b"off"), "serialNumber": base64(b"1"), "enabled": false},
            {"id": "d", "last_modified": 1, "issuerName": "not base64 at all!", "serialNumber": base64(b"1")},
            {"id": "e", "last_modified": 1, "subject": base64(&subject), "pubKeyHash": base64(b"short")},
        ]),
    );
    let onecrl = signer.verified(&onecrl, &ONECRL, None).expect("signed");
    let entries = mozilla::onecrl(&onecrl);
    assert_eq!(entries.disabled, 1);
    assert_eq!(entries.unread, vec!["d".to_owned(), "e".to_owned()]);
    let crlite = signer.signed(
        &CERT_REVOCATIONS,
        1_798_500_000_000,
        &json!([
            filter_record("full", "default", None, 1, &bytes),
            filter_record("delta", "default", Some("full"), 2, &bytes),
        ]),
    );
    let crlite = signer
        .verified(&crlite, &CERT_REVOCATIONS, None)
        .expect("signed");
    let sha256 = atomos_cryptography::digest::content(&bytes);
    let attachments = BTreeMap::from([(sha256, bytes.clone())]);
    let written = mozilla::compiled(&onecrl, &crlite, &attachments).expect("written");
    let list = List::read(written.as_slice()).expect("a list");
    assert_eq!(list.crlite_moment(), Moment(1_798_500_000_000));
    assert_eq!(list.onecrl_moment(), Moment(1_798_000_000_000));
    let digest = |parts: &[&[u8]]| atomos_cryptography::digest::content(&parts.concat());
    let listed = Certificate {
        subject_key: [0; 32],
        issuer_serial: digest(&[&issuer, &serial]),
        subject_and_key: [0; 32],
    };
    assert!(list.onecrl(&listed));
    let by_key = Certificate {
        subject_key: [0; 32],
        issuer_serial: [0; 32],
        subject_and_key: digest(&[&subject, &key]),
    };
    assert!(list.onecrl(&by_key));
    let off = Certificate {
        subject_key: [0; 32],
        issuer_serial: digest(&[b"off", b"1"]),
        subject_and_key: [0; 32],
    };
    assert!(!list.onecrl(&off));

    // An attachment not at hand, or not the file its record names.
    assert!(matches!(
        mozilla::compiled(&onecrl, &crlite, &BTreeMap::new()),
        Err(Uncompiled::Missing { id }) if id == "full"
    ));
    let cut = BTreeMap::from([(sha256, bytes[..bytes.len() - 1].to_vec())]);
    assert!(matches!(
        mozilla::compiled(&onecrl, &crlite, &cut),
        Err(Uncompiled::Unmatched(Unmatched::Size { id, .. })) if id == "full"
    ));
    // Filters that do not read as CRLite's.
    let broken = b"no filter".to_vec();
    let crlite = signer.signed(
        &CERT_REVOCATIONS,
        1_798_500_000_000,
        &json!([filter_record("full", "default", None, 1, &broken)]),
    );
    let crlite = signer
        .verified(&crlite, &CERT_REVOCATIONS, None)
        .expect("signed");
    let attachments = BTreeMap::from([(atomos_cryptography::digest::content(&broken), broken)]);
    assert!(matches!(
        mozilla::compiled(&onecrl, &crlite, &attachments),
        Err(Uncompiled::Unread(_))
    ));
}

/// Verifies: REQ-REVOCATION-17. Technique: partition, boundary. Oracle: specification.
/// Mozilla's addresses are its own hosts' alone: a changeset's at the
/// settings' server -- each row's source of the catalogue -- an
/// attachment's at the attachments' server where its location is a plain
/// relative path and nowhere else; and the names the set keeps the files
/// under are names a set may hold: a chain's its address's last part where
/// Mozilla's chains' host serves it, of at most 64 lower-case letters,
/// digits, `.` and `-`, ending in `.chain`; an attachment's the first half
/// of its signed SHA-256.
#[test]
fn every_file_is_asked_at_mozilla_s_hosts_and_kept_under_a_name_a_set_holds() {
    assert_eq!(
        mozilla::changeset(&ONECRL),
        "https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/\
         onecrl/changeset?_expected=0"
    );
    for collection in [&ONECRL, &CERT_REVOCATIONS] {
        let row = catalogue::row(Program::Revocation, collection.name).expect("a row");
        assert_eq!(row.source, mozilla::changeset(collection));
        assert_eq!(row.host().as_deref(), Some(mozilla::SETTINGS_HOST));
    }
    assert_eq!(
        mozilla::changeset_name(&CERT_REVOCATIONS),
        "cert-revocations.json"
    );
    assert_eq!(
        mozilla::attachment("security-state-staging/cert-revocations/a-b_c.delta").as_deref(),
        Some(
            "https://firefox-settings-attachments.cdn.mozilla.net/security-state-staging/\
             cert-revocations/a-b_c.delta"
        )
    );
    for refused in [
        "",
        "/absolute",
        "a//b",
        "a/../b",
        "./a",
        "a?b",
        "a#b",
        "a b",
        "https://elsewhere.test/a",
        "a/",
    ] {
        assert_eq!(mozilla::attachment(refused), None, "{refused:?}");
    }
    assert_eq!(
        mozilla::chain_name(X5U),
        Some("onecrl.content-signature.mozilla.org-2036-01-01-00-00-00.chain")
    );
    let longest = format!("{}.chain", "a".repeat(mozilla::NAME_MOST - 6));
    assert_eq!(
        mozilla::chain_name(&format!(
            "https://content-signature-2.cdn.mozilla.net/g/{longest}"
        )),
        Some(longest.as_str())
    );
    for refused in [
        "https://elsewhere.test/g/chains/a.chain",
        "http://content-signature-2.cdn.mozilla.net/g/a.chain",
        "https://content-signature-2.cdn.mozilla.net/g/a.pem",
        "https://content-signature-2.cdn.mozilla.net/g/.chain",
        "https://content-signature-2.cdn.mozilla.net/g/-a.chain",
        "https://content-signature-2.cdn.mozilla.net/g/a b.chain",
        "https://content-signature-2.cdn.mozilla.net/g/A.chain",
        "https://content-signature-2.cdn.mozilla.net/g/a_b.chain",
        &format!("https://content-signature-2.cdn.mozilla.net/g/a{longest}"),
        "https://content-signature-2.cdn.mozilla.net//a.chain",
        "https://content-signature-2.cdn.mozilla.net/../a.chain",
        "https://content-signature-2.cdn.mozilla.net/g/a.chain?b",
    ] {
        assert_eq!(mozilla::chain_name(refused), None, "{refused:?}");
    }
    let name = mozilla::attachment_name(&[0xab; 32]);
    assert_eq!(name, format!("{}.attachment", "ab".repeat(16)));
    assert!(name.len() <= mozilla::NAME_MOST);
}

/// Verifies: REQ-REVOCATION-19, REQ-PROGDATA-1. Technique: partition. Oracle: specification.
/// Mozilla's two collections are rows of the one catalogue, of the
/// program `revocation` and the kind of signed changesets, withheld --
/// Mozilla states no terms for their data, and a project's router passes
/// them on -- so that no machine asks them until Mozilla says in writing
/// that it may: no row of them is taken, and the publishers' policy names
/// none of Mozilla's hosts. Behind a router the client reaches the router
/// alone, and every request says no more of the machine than
/// `atomos/<version>`.
#[test]
fn mozilla_s_collections_are_rows_withheld_until_mozilla_states_its_terms() {
    use atomos_http_agent::policy::{PROGRAM_DATA, ROUTED_DATA, Reach};
    let rows: Vec<&Row> = catalogue::ROWS
        .iter()
        .filter(|row| row.program == Program::Revocation)
        .collect();
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(row.kind, Kind::Changeset);
        assert_eq!(row.publisher, "Mozilla");
        assert!(!row.licence.passing_on && !row.licence.deriving);
        assert!(
            matches!(row.taken, Taken::Withheld(why) if why.contains("cr-2")),
            "{:?}",
            row.taken
        );
        assert!(!row.passed_on() && !row.derived());
    }
    assert_eq!(
        catalogue::taken(Program::Revocation, None),
        Vec::<&Row>::new()
    );
    assert_eq!("revocation".parse::<Program>(), Ok(Program::Revocation));
    let Reach::Named(hosts) = PROGRAM_DATA.reach() else {
        panic!("the publishers' policy names its hosts");
    };
    for host in [
        mozilla::SETTINGS_HOST,
        mozilla::ATTACHMENTS_HOST,
        mozilla::CHAINS_HOST,
    ] {
        assert!(!hosts.contains(&host), "{host}");
    }
    assert_eq!(ROUTED_DATA.reach(), Reach::Named(&[]));
    assert_eq!(ROUTED_DATA.redirects(), 0);
    assert_eq!(
        atomos_http_agent::USER_AGENT,
        format!("atomos/{}", env!("CARGO_PKG_VERSION"))
    );
    // On a machine, the run takes the rows the catalogue takes: none, and
    // nothing is asked.
    let directory = tempfile::tempdir().expect("a directory");
    let context = Context {
        directory: directory.path().join("data"),
        ..Context::of_the_machine(NOW, Checked::Not(Unchecked::TestAuthority))
    };
    let mut journal = Vec::new();
    let status = run::run(&[OsString::from("revocation")], &context, &mut journal);
    assert_eq!((status, journal.as_slice()), (0, &b""[..]));
}

/// The rows a test's run asks: every row of the program, those withheld as
/// well, so that the kind's path is tested before Mozilla's terms allow it.
fn every_row(program: Program, _: Option<&[String]>) -> Vec<&'static Row> {
    catalogue::ROWS
        .iter()
        .filter(|row| row.program == program)
        .collect()
}

/// OneCRL's row alone: a run not given both collections.
fn onecrl_alone(program: Program, languages: Option<&[String]>) -> Vec<&'static Row> {
    every_row(program, languages)
        .into_iter()
        .filter(|row| row.word == ONECRL.name)
        .collect()
}

/// A world of the fetcher's: Mozilla's three hosts on one publisher of the
/// loopback, a project's router on another, the tests' own signer, and the
/// machine's places in a directory of the test's.
struct World {
    /// The data's directory, the list and the floor.
    directory: tempfile::TempDir,
    /// Mozilla, each file at `/<host><path>` of its address.
    mozilla: Published,
    /// The project's router, each file at `/data/revocation/<name>`.
    router: Published,
    /// The signer.
    signer: &'static Signer,
}

/// Where a router serves the files of its set.
const ROUTED: &str = "/data/revocation/";

impl World {
    /// A world in which nothing is published yet.
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(directory.path().join("lists")).expect("made");
        Self {
            directory,
            mozilla: Published::start(),
            router: Published::start(),
            signer: Signer::shared(),
        }
    }

    /// The program's directory.
    fn program(&self) -> PathBuf {
        self.directory.path().join("data").join("revocation")
    }

    /// The run's context at `now`, in seconds since 1970.
    fn context(&self, now: u64) -> Context {
        let (mozilla, router) = (self.mozilla.pem().to_owned(), self.router.pem().to_owned());
        let here = self.mozilla.url("");
        let (source, named) = (here.clone(), here.clone());
        Context {
            directory: self.directory.path().join("data"),
            baseline: self.directory.path().join("baseline"),
            client: Box::new(move |origin| match origin {
                Origin::Publishers => Client::trusting_only(
                    atomos_http_agent::policy::PROGRAM_DATA,
                    &mozilla,
                    Authority::Project,
                    Checked::Not(Unchecked::TestAuthority),
                )
                .expect("a client")
                .reaching(&here),
                Origin::Router(address) => Client::trusting_only(
                    atomos_http_agent::policy::ROUTED_DATA,
                    &router,
                    Authority::Project,
                    Checked::Not(Unchecked::TestAuthority),
                )
                .expect("a client")
                .reaching(address),
            }),
            source: Box::new(move |row| {
                format!("{source}/{}", row.source.trim_start_matches("https://"))
            }),
            rows: every_row,
            steps: atomos_feeds::data::step::of,
            signed: Signed {
                root: Ok(self.signer.root.clone()),
                checked: Checked::Not(Unchecked::TestAuthority),
                list: self.directory.path().join("lists/list"),
                floor: self.directory.path().join("floor"),
                named: Box::new(move |address| {
                    format!("{named}/{}", address.trim_start_matches("https://"))
                }),
            },
            now,
        }
    }

    /// The path Mozilla's `address` is published at on the test's Mozilla.
    fn path(address: &str) -> String {
        format!("/{}", address.trim_start_matches("https://"))
    }

    /// `bytes` published by Mozilla at its `address`, with an entity tag of
    /// its own.
    fn at_mozilla(&self, address: &str, bytes: &[u8]) {
        self.mozilla.publish(&Self::path(address), document(bytes));
    }

    /// Mozilla's two changesets of `onecrl` and `crlite` published, with
    /// the signer's chain and each of `filters`.
    fn publish(&self, (onecrl, crlite): (&[u8], &[u8]), filters: &[(&str, &[u8])]) {
        self.at_mozilla(&mozilla::changeset(&ONECRL), onecrl);
        self.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), crlite);
        self.at_mozilla(X5U, &self.signer.chain);
        for (id, bytes) in filters {
            self.at_mozilla(
                &mozilla::attachment(&format!(
                    "security-state-staging/cert-revocations/{id}.filter"
                ))
                .expect("an address"),
                bytes,
            );
        }
    }

    /// The router's set served as its files: every file of `set`, as
    /// 06-edge's route is to serve it.
    fn route(&self, set: &Path) {
        for entry in std::fs::read_dir(set).expect("a set") {
            let entry = entry.expect("an entry");
            let bytes = std::fs::read(entry.path()).expect("a file");
            self.router.publish(
                &format!("{ROUTED}{}", entry.file_name().to_string_lossy()),
                document(&bytes),
            );
        }
    }

    /// The run with `words` after `data` at `now` in `context`: its exit
    /// status and what it said.
    fn ran(words: &[&str], context: &Context) -> (u8, String) {
        let mut journal = Vec::new();
        let words: Vec<OsString> = words.iter().map(OsString::from).collect();
        let status = run::run(&words, context, &mut journal);
        (status, String::from_utf8(journal).expect("text"))
    }

    /// The run at `now` asking Mozilla.
    fn run(&self, now: u64) -> (u8, String) {
        Self::ran(&["revocation"], &self.context(now))
    }

    /// The machine's list, as written.
    fn list(&self) -> Option<List<Vec<u8>>> {
        List::read(std::fs::read(self.directory.path().join("lists/list")).ok()?).ok()
    }

    /// The set read.
    fn set(&self) -> PathBuf {
        set::of(&self.program())
    }

    /// The names of the set's files, sorted.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.set())
            .expect("a set")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }
}

/// `bytes` as a document published with an entity tag of their SHA-256.
fn document(bytes: &[u8]) -> Document {
    Document {
        body: bytes.to_vec(),
        entity_tag: Some(format!(
            "\"{}\"",
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
        )),
        ..Document::default()
    }
}

/// OneCRL's changeset of the moment `moment`, in milliseconds, of one entry.
fn onecrl_of(signer: &Signer, moment: u64) -> Vec<u8> {
    let base64 = atomos_cryptography::base64::encode;
    signer.signed(
        &ONECRL,
        moment,
        &json!([{"id": "a", "last_modified": moment, "issuerName": base64(b"issuer"), "serialNumber": base64(b"1")}]),
    )
}

/// CRLite's changeset of the moment `moment` of `filters`, each an id and
/// its bytes: the first the full filter, each after it a delta of the one
/// before.
fn crlite_of(signer: &Signer, moment: u64, filters: &[(&str, &[u8])]) -> Vec<u8> {
    let records: Vec<Value> = filters
        .iter()
        .enumerate()
        .map(|(index, (id, bytes))| {
            let parent = index.checked_sub(1).map(|before| filters[before].0);
            filter_record(id, "default", parent, moment - 10 + index as u64, bytes)
        })
        .collect();
    signer.signed(&CERT_REVOCATIONS, moment, &Value::Array(records))
}

/// A moment in milliseconds, `hours` before [`NOW`].
fn before_now(hours: u64) -> u64 {
    (NOW - hours * 3600) * 1000
}

/// The paths a publisher heard, in order.
fn paths(published: &Published) -> Vec<String> {
    published
        .heard()
        .into_iter()
        .map(|heard| heard.path)
        .collect()
}

/// The name the set keeps `bytes` under as an attachment.
fn attachment_name(bytes: &[u8]) -> String {
    mozilla::attachment_name(&atomos_cryptography::digest::content(bytes))
}

/// Verifies: REQ-REVOCATION-15, REQ-REVOCATION-17, REQ-REVOCATION-18. Technique: scenario. Oracle: specification.
/// A machine outside any project fetches for itself: it asks Mozilla's
/// two changesets, the chain their signature names and the filters, takes
/// them, keeps them as served in its set with the licences' file and
/// writes the list of them, said current; an hour later nothing is due and
/// nothing is asked; once a publication is due both changesets are asked
/// conditionally, answered unchanged, what is known of them written into
/// the set in place, and the list stays as it was, nothing said again.
#[test]
fn a_machine_without_a_router_fetches_for_itself() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let crlite = crlite_of(
        world.signer,
        before_now(2),
        &[("full", &bytes), ("delta", &bytes)],
    );
    world.publish((&onecrl, &crlite), &[("full", &bytes), ("delta", &bytes)]);
    let (status, said) = world.run(NOW);
    assert_eq!(status, 0, "{said}");
    let list = world.list().expect("a list");
    assert_eq!(list.crlite_moment(), Moment(before_now(2)));
    assert_eq!(list.onecrl_moment(), Moment(before_now(100)));
    assert!(said.contains("revocation: the list is current"), "{said}");
    assert!(said.contains("revocation: a new list written"), "{said}");
    assert!(
        said.contains("revocation: cert-revocations: a new changeset of 2 records"),
        "{said}"
    );
    let heard = paths(&world.mozilla);
    assert_eq!(heard.len(), 4, "{heard:?}");
    assert!(
        heard.iter().all(|path| {
            path.starts_with("/firefox.settings.services.mozilla.com/")
                || path.starts_with("/firefox-settings-attachments.cdn.mozilla.net/")
                || path.starts_with("/content-signature-2.cdn.mozilla.net/")
        }),
        "{heard:?}"
    );
    assert_eq!(
        world.names(),
        vec![
            attachment_name(&bytes),
            "cert-revocations.json".to_owned(),
            "cert-revocations.kept".to_owned(),
            set::LICENCES.to_owned(),
            "onecrl.content-signature.mozilla.org-2036-01-01-00-00-00.chain".to_owned(),
            "onecrl.json".to_owned(),
            "onecrl.kept".to_owned(),
        ]
    );
    assert_eq!(
        std::fs::read(world.set().join("cert-revocations.json")).expect("kept"),
        crlite,
        "kept byte for byte as served"
    );
    let licences = std::fs::read_to_string(world.set().join(set::LICENCES)).expect("the licences");
    assert!(licences.contains("published by Mozilla"), "{licences}");
    assert!(licences.contains("licence: none stated"), "{licences}");

    let (status, said) = world.run(NOW + 3600);
    assert_eq!((status, said.as_str()), (0, ""));
    assert_eq!(world.mozilla.heard().len(), 4, "nothing asked");

    let (status, said) = world.run(NOW + 11 * 3600);
    assert_eq!((status, said.as_str()), (0, ""));
    let heard = world.mozilla.heard();
    assert_eq!(heard.len(), 6);
    assert!(
        heard[4..]
            .iter()
            .all(|heard| heard.conditional && heard.status == 304)
    );
    assert_eq!(
        world.list().expect("a list").crlite_moment(),
        Moment(before_now(2))
    );
    let known = atomos_feeds::kept::read(
        &std::fs::read_to_string(set::kept_file(&world.set(), "onecrl")).expect("kept"),
    )
    .expect("reads");
    assert_eq!(known.fetched, NOW + 11 * 3600, "confirmed in place");
}

/// Verifies: REQ-REVOCATION-15. Technique: scenario, fault-injection. Oracle: specification.
/// A changeset whose signature does not hold -- a record changed after it
/// was signed -- is not taken, and said with why; the list written of the
/// changesets taken before stays, and the set holds them as they were.
#[test]
fn a_forged_changeset_is_refused_and_the_list_before_stays() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    let written = std::fs::read(world.directory.path().join("lists/list")).expect("a list");
    let newer = crlite_of(world.signer, before_now(1) + 1, &[("full", &bytes)]);
    // A member added to a record after it was signed.
    let forged = String::from_utf8(newer)
        .expect("text")
        .replace("\"incremental\":false", "\"incremental\":false,\"x\":1");
    assert!(forged.contains("\"x\":1"));
    world.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), forged.as_bytes());
    let (status, said) = world.run(NOW + 13 * 3600);
    assert_eq!(status, 0);
    assert!(
        said.contains(
            "revocation: cert-revocations: the changeset sent is not taken: no signature of the \
             changeset is Mozilla's over the security-state/cert-revocations collection"
        ),
        "{said}"
    );
    assert_eq!(
        std::fs::read(world.directory.path().join("lists/list")).expect("a list"),
        written
    );
    assert_eq!(
        std::fs::read(world.set().join("cert-revocations.json")).expect("kept"),
        crlite
    );
}

/// A source of the test's own over the machine's list as the runs write
/// it, judging a chain by the one call (`atomos_revocation::judge`) as the
/// machine's source judges one of the public web: the list read anew at
/// each question, where the machine's source reads it once at its renewal.
struct HeldList(PathBuf);

impl Revocation for HeldList {
    fn judge(&self, chain: &Description, _: SystemTime) -> Judgement {
        let list = std::fs::read(&self.0)
            .ok()
            .and_then(|bytes| List::read(bytes).ok());
        let chain = atomos_revocation::Chain::described(atomos_revocation::Anchor::Public, chain);
        Judgement {
            verdict: atomos_revocation::judge(list.as_ref(), None, &chain),
            late: None,
        }
    }

    fn standing_of(&self, _: &Digest, _: SystemTime) -> Judgement {
        Judgement {
            verdict: Verdict::Unknown {
                reason: Reason::NoList,
            },
            late: None,
        }
    }
}

/// Verifies: REQ-REVOCATION-37. Technique: scenario, state-transition. Oracle: specification.
/// By decision 0415 items 5 and 7, a signer's chain is judged by the list
/// the machine holds, as every chain is, the list held until a new one is
/// verified. A first run, no list held, refuses nothing for want of one
/// and takes OneCRL's changeset, which lists the signer's own
/// intermediate; at the next publication a changeset signed through that
/// intermediate is refused, naming OneCRL and the held list's moment, and
/// the list taken before stays.
#[test]
fn a_changeset_whose_signer_s_intermediate_the_held_onecrl_lists_is_refused() {
    let world = World::new();
    let bytes = filter();
    let chain = atomos_cryptography::certificate::Certificate::read_pem_chain(&world.signer.chain)
        .expect("the signer's chain");
    let middle = chain.get(1).expect("its intermediate");
    let base64 = atomos_cryptography::base64::encode;
    let listed = before_now(100);
    let onecrl = world.signer.signed(
        &ONECRL,
        listed,
        &json!([{
            "id": "a",
            "last_modified": listed,
            "issuerName": base64(&middle.issuer_der().expect("its issuer")),
            "serialNumber": base64(&middle.serial().expect("its serial")),
        }]),
    );
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    let held = |now: u64| {
        let mut context = world.context(now);
        context.signed.checked = Checked::By(Arc::new(HeldList(
            world.directory.path().join("lists/list"),
        )));
        World::ran(&["revocation"], &context)
    };
    let (status, said) = held(NOW);
    assert_eq!(status, 0, "{said}");
    let written = std::fs::read(world.directory.path().join("lists/list")).expect("a list");
    let newer = crlite_of(world.signer, before_now(1) + 1, &[("full", &bytes)]);
    world.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), &newer);
    let (status, said) = held(NOW + 13 * 3600);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains(&format!(
            "the signer's chain is refused by the revocation check: the certificate of \
             onecrl.content-signature.mozilla.org, serial 03, or one of its chain, is revoked, \
             as Mozilla's OneCRL said, as of {listed} (milliseconds since 1970)"
        )),
        "{said}"
    );
    assert_eq!(
        std::fs::read(world.directory.path().join("lists/list")).expect("a list"),
        written
    );
}

/// Verifies: REQ-REVOCATION-15. Technique: scenario, state-transition. Oracle: specification.
/// A changeset older than the one held -- Mozilla's own, replayed by a
/// copy -- is not taken, nor one older than the image's floor where
/// nothing is held yet; each said as replayed or served late.
#[test]
fn a_replayed_older_changeset_is_refused() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let old = crlite_of(world.signer, before_now(30), &[("full", &bytes)]);
    let new = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &new), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    world.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), &old);
    let (status, said) = world.run(NOW + 13 * 3600);
    assert_eq!(status, 0);
    assert!(
        said.contains(
            "a copy served late or replayed, which would take back what Mozilla published"
        ),
        "{said}"
    );
    assert_eq!(
        world.list().expect("a list").crlite_moment(),
        Moment(before_now(2))
    );

    // The image's floor, newer than what is served, on a new machine.
    let fresh = World::new();
    fresh.publish((&onecrl, &old), &[("full", &bytes)]);
    let floor = mozilla::compiled(
        &fresh
            .signer
            .verified(&onecrl, &ONECRL, None)
            .expect("signed"),
        &fresh
            .signer
            .verified(&new, &CERT_REVOCATIONS, None)
            .expect("signed"),
        &BTreeMap::from([(atomos_cryptography::digest::content(&bytes), bytes.clone())]),
    )
    .expect("a list");
    std::fs::write(fresh.directory.path().join("floor"), &floor).expect("written");
    let (status, said) = fresh.run(NOW);
    assert_eq!(status, 0);
    assert!(said.contains("a copy served late or replayed"), "{said}");
    assert!(
        fresh.list().is_none(),
        "no list written of what the floor is newer than"
    );
    assert!(said.contains("revocation: the list is current"), "{said}");
}

/// Verifies: REQ-REVOCATION-15, REQ-REVOCATION-18. Technique: scenario, fault-injection. Oracle: specification.
/// The set read back is held to what a changeset that arrives is held to:
/// a set put back older than the machine's list -- a state restored, a
/// disk rolled back -- is not taken again where its server cannot be
/// asked, said as replayed; the list stays as it was, never written of the
/// older set; and once the server answers, the newer changeset is taken
/// and a set no older than the list staged in its place.
#[test]
fn a_set_put_back_older_than_the_list_is_not_taken() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let old = crlite_of(world.signer, before_now(30), &[("full", &bytes)]);
    world.publish((&onecrl, &old), &[("full", &bytes)]);
    assert_eq!(world.run(NOW - 26 * 3600).0, 0);
    let kept: Vec<(String, Vec<u8>)> = world
        .names()
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(world.set().join(&name)).expect("a file");
            (name, bytes)
        })
        .collect();
    let new = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &new), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    let written = std::fs::read(world.directory.path().join("lists/list")).expect("a list");
    assert_eq!(
        world.list().expect("a list").crlite_moment(),
        Moment(before_now(2))
    );
    // The older set put back, and Mozilla out of reach.
    std::fs::remove_dir_all(world.set()).expect("removed");
    std::fs::create_dir(world.set()).expect("made");
    for (name, bytes) in &kept {
        std::fs::write(world.set().join(name), bytes).expect("written");
    }
    world.mozilla.publish(
        &World::path(&mozilla::changeset(&CERT_REVOCATIONS)),
        Document {
            status: Some(500),
            ..Document::default()
        },
    );
    let (status, said) = world.run(NOW + 13 * 3600);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("revocation: cert-revocations: the changeset held is not taken again"),
        "{said}"
    );
    assert!(said.contains("a copy served late or replayed"), "{said}");
    assert_eq!(
        std::fs::read(world.directory.path().join("lists/list")).expect("a list"),
        written,
        "the list is never written of the older set"
    );
    world.publish((&onecrl, &new), &[("full", &bytes)]);
    let (status, said) = world.run(NOW + 14 * 3600);
    assert_eq!(status, 0, "{said}");
    assert_eq!(
        std::fs::read(world.set().join("cert-revocations.json")).expect("kept"),
        new
    );
}

/// Verifies: REQ-REVOCATION-15. Technique: scenario, boundary. Oracle: specification.
/// A filter cut short on its way is not the file its signed record names:
/// the new changeset is not taken, said, and the changeset held and its
/// filters stay; on a machine that holds none, no list is written and its
/// absence is said.
#[test]
fn a_cut_filter_keeps_the_changeset_before() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes[..bytes.len() / 2])]);
    let (status, said) = world.run(NOW);
    assert_eq!(status, 0);
    assert!(
        said.contains("is not taken: the attachment of the record \"full\" is"),
        "{said}"
    );
    assert!(said.contains("revocation: there is no list"), "{said}");
    assert!(world.list().is_none());

    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    assert_eq!(world.run(NOW + 3600).0, 0);
    let other = crlite_of(
        world.signer,
        before_now(1),
        &[("full", &bytes), ("next", &onecrl)],
    );
    world.publish((&onecrl, &other), &[("next", &onecrl[..10])]);
    let (status, said) = world.run(NOW + 14 * 3600);
    assert_eq!(status, 0);
    assert!(
        said.contains("is not taken: the attachment of the record \"next\""),
        "{said}"
    );
    assert_eq!(
        world.list().expect("a list").crlite_moment(),
        Moment(before_now(2))
    );
}

/// Verifies: REQ-REVOCATION-17, REQ-REVOCATION-18. Technique: scenario, state-transition. Oracle: specification.
/// A machine behind a router asks the router alone -- never a host of
/// Mozilla's -- and takes what the router keeps as Mozilla served it, by
/// the names of the router's set; a router that withholds every newer
/// changeset leaves the machine's list in use, said late once its newest
/// signed moment is more than 36 hours old, said once, and current again
/// once the router serves a newer one.
#[test]
fn a_machine_behind_a_router_that_withholds_says_its_list_late() {
    let router = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(router.signer, before_now(100));
    let crlite = crlite_of(router.signer, before_now(2), &[("full", &bytes)]);
    router.publish((&onecrl, &crlite), &[("full", &bytes)]);
    assert_eq!(router.run(NOW).0, 0);
    let machine = World::new();
    router.route(&router.set());
    let from = router.router.url(ROUTED);
    let (status, said) = machine_run(&machine, &router, &from, NOW + 600);
    assert_eq!(status, 0, "{said}");
    assert_eq!(
        machine.list().expect("a list").crlite_moment(),
        Moment(before_now(2))
    );
    assert!(paths(&machine.mozilla).is_empty(), "Mozilla is never asked");
    let asked = paths(&router.router);
    assert!(
        asked.iter().all(|path| path.starts_with(ROUTED)),
        "{asked:?}"
    );
    assert!(
        asked.contains(&format!("{ROUTED}cert-revocations.json")),
        "{asked:?}"
    );

    // Nothing newer for days: late at 36 hours, said once.
    let (_, said) = machine_run(&machine, &router, &from, NOW + 30 * 3600);
    assert!(!said.contains("late"), "{said}");
    let (_, said) = machine_run(&machine, &router, &from, NOW + 35 * 3600);
    assert!(
        said.contains(
            "revocation: the list is late: its newest signed moment is 1 d 13 h old, more than \
             1 d 12 h; it is used still, and what it lists stays revoked"
        ),
        "{said}"
    );
    let (_, said) = machine_run(&machine, &router, &from, NOW + 48 * 3600);
    assert!(!said.contains("late"), "said once: {said}");
    assert!(machine.list().is_some(), "a late list is used still");

    // The router serves a newer one again.
    let newer = crlite_of(router.signer, (NOW + 49 * 3600) * 1000, &[("full", &bytes)]);
    router.publish((&onecrl, &newer), &[("full", &bytes)]);
    assert_eq!(router.run(NOW + 50 * 3600).0, 0);
    router.route(&router.set());
    let (_, said) = machine_run(&machine, &router, &from, NOW + 51 * 3600);
    assert!(said.contains("revocation: the list is current"), "{said}");
    assert!(paths(&machine.mozilla).is_empty(), "Mozilla is never asked");
}

/// `machine` run at `now` from its router at `from`, `router`'s set: as
/// [`World::run`], its root the signer's of the world, its publishers'
/// client one that reaches no test's server.
fn machine_run(machine: &World, router: &World, from: &str, now: u64) -> (u8, String) {
    let mut context = machine.context(now);
    let pem = router.router.pem().to_owned();
    context.client = Box::new(move |origin| match origin {
        Origin::Router(address) => Client::trusting_only(
            atomos_http_agent::policy::ROUTED_DATA,
            &pem,
            Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client")
        .reaching(address),
        Origin::Publishers => Client::new(
            atomos_http_agent::policy::PROGRAM_DATA,
            Checked::Not(Unchecked::TestAuthority),
        ),
    });
    World::ran(&["revocation", "--from", from], &context)
}

/// Verifies: REQ-REVOCATION-19. Technique: scenario. Oracle: specification.
/// A server that answers 503 with `Retry-After` is left alone until then:
/// the run that heard it says so and asks nothing more, a run before the
/// moment asks nothing; a wait remembered past a day -- a clock that was
/// ahead -- is none.
#[test]
fn a_server_s_retry_after_is_honoured() {
    let world = World::new();
    world.mozilla.publish(
        &World::path(&mozilla::changeset(&ONECRL)),
        Document {
            status: Some(503),
            retry_after: Some("7200".to_owned()),
            ..Document::default()
        },
    );
    let (status, said) = world.run(NOW);
    assert_eq!(status, 0);
    assert!(
        said.contains("revocation: onecrl: its server asked to be left alone for 120 minutes"),
        "{said}"
    );
    assert_eq!(
        world.mozilla.heard().len(),
        1,
        "nothing more asked in the run"
    );
    let asked = world.mozilla.heard().len();
    let (_, said) = world.run(NOW + 3600);
    assert!(
        said.contains("revocation: its server asked to be left alone for 1 h more"),
        "{said}"
    );
    assert_eq!(world.mozilla.heard().len(), asked, "nothing asked");
    std::fs::write(
        atomos_feeds::kept::waiting_file(&world.program(), "revocation"),
        (NOW + 3 * 86_400).to_string(),
    )
    .expect("written");
    world.run(NOW + 7200);
    assert!(world.mozilla.heard().len() > asked, "asked again");

    // Once its server asked to be left alone, a run asks no chain either:
    // a chain the changeset held needs, taken away, is not fetched again.
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    std::fs::remove_file(
        world
            .set()
            .join("onecrl.content-signature.mozilla.org-2036-01-01-00-00-00.chain"),
    )
    .expect("removed");
    world.mozilla.publish(
        &World::path(&mozilla::changeset(&ONECRL)),
        Document {
            status: Some(429),
            retry_after: Some("600".to_owned()),
            ..Document::default()
        },
    );
    let asked = world.mozilla.heard().len();
    let (_, said) = world.run(NOW + 13 * 3600);
    assert_eq!(world.mozilla.heard().len(), asked + 1, "{said}");
    assert!(
        said.contains("revocation: onecrl: the changeset held is not taken again"),
        "{said}"
    );
}

/// Verifies: REQ-REVOCATION-18. Technique: scenario. Oracle: specification.
/// A machine that reaches nothing and holds nothing, without a floor, says
/// there is no list, once; with the image's floor its list is the floor's,
/// said current or late by the floor's moment.
#[test]
fn a_machine_that_reaches_nothing_says_whether_it_has_a_list() {
    let world = World::new();
    let (status, said) = world.run(NOW);
    assert_eq!(status, 0);
    assert!(
        said.contains("<3>atomos-feeds: revocation: there is no list"),
        "{said}"
    );
    let (_, said) = world.run(NOW + 60);
    assert!(!said.contains("there is no list"), "said once: {said}");
    let bytes = filter();
    let floor = mozilla::compiled(
        &world
            .signer
            .verified(&onecrl_of(world.signer, before_now(100)), &ONECRL, None)
            .expect("signed"),
        &world
            .signer
            .verified(
                &crlite_of(world.signer, before_now(40), &[("full", &bytes)]),
                &CERT_REVOCATIONS,
                None,
            )
            .expect("signed"),
        &BTreeMap::from([(atomos_cryptography::digest::content(&bytes), bytes.clone())]),
    )
    .expect("a list");
    std::fs::write(world.directory.path().join("floor"), &floor).expect("written");
    let (_, said) = world.run(NOW + 120);
    assert!(
        said.contains("<4>atomos-feeds: revocation: the list is late"),
        "{said}"
    );
}

/// Verifies: REQ-REVOCATION-15. Technique: scenario. Oracle: specification.
/// A new full filter takes the place of the old filters in the set: the
/// set staged anew holds what its changesets name and no more.
#[test]
fn the_set_holds_what_its_changesets_name_and_no_more() {
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let first = crlite_of(world.signer, before_now(14), &[("full", &bytes)]);
    world.publish((&onecrl, &first), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    let other: Vec<u8> = bytes.iter().rev().copied().collect();
    let second = crlite_of(world.signer, before_now(1), &[("new", &other)]);
    world.publish((&onecrl, &second), &[("new", &other)]);
    let (_, said) = world.run(NOW + 3600);
    assert!(
        !world.set().join(attachment_name(&bytes)).exists(),
        "{said}"
    );
    assert!(world.set().join(attachment_name(&other)).exists(), "{said}");
}

/// Verifies: REQ-REVOCATION-18. Technique: fault-injection. Oracle: specification.
/// What the machine cannot write itself ends the run with 2, said: a
/// program's directory whose place is a file, a set that cannot be staged,
/// and a list whose directory is not there; a state or a wait that cannot
/// be remembered is said, and the run goes on.
#[test]
fn what_the_machine_cannot_write_is_said() {
    let world = World::new();
    std::fs::write(world.directory.path().join("data"), b"a file").expect("written");
    let (status, said) = world.run(NOW);
    assert_eq!(status, 2);
    assert!(
        said.contains("<3>atomos-feeds: revocation: its directory "),
        "{said}"
    );

    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    std::fs::create_dir_all(world.program()).expect("made");
    std::fs::write(world.program().join(set::STAGED), b"in the way").expect("written");
    let (status, said) = world.run(NOW);
    assert_eq!(status, 2);
    assert!(
        said.contains("revocation: its set could not be written"),
        "{said}"
    );
    assert!(world.list().is_none(), "{said}");
    std::fs::remove_file(world.program().join(set::STAGED)).expect("removed");

    std::fs::remove_dir(world.directory.path().join("lists")).expect("removed");
    std::fs::create_dir(world.program().join(signed::STATE)).expect("made");
    let (status, said) = world.run(NOW + 60);
    assert_eq!(status, 2);
    assert!(said.contains("revocation: the list "), "{said}");
    assert!(said.contains("could not be written"), "{said}");
    std::fs::create_dir(world.directory.path().join("lists")).expect("made");
    let (status, said) = world.run(NOW + 120);
    assert_eq!(status, 0);
    assert!(said.contains("revocation: the list is current"), "{said}");
    assert!(said.contains(&format!("{}: ", signed::STATE)), "{said}");

    // A server's wish that cannot be remembered is said all the same.
    let world = World::new();
    std::fs::create_dir_all(atomos_feeds::kept::waiting_file(
        &world.program(),
        "revocation",
    ))
    .expect("made");
    world.mozilla.publish(
        &World::path(&mozilla::changeset(&ONECRL)),
        Document {
            status: Some(429),
            ..Document::default()
        },
    );
    let (_, said) = world.run(NOW);
    assert!(
        said.contains("left alone for 60 minutes, which could not be remembered"),
        "{said}"
    );
}

/// Verifies: REQ-REVOCATION-15, REQ-REVOCATION-17. Technique: fault-injection, partition. Oracle: specification.
/// Each file that does not arrive is said, and nothing it would have
/// carried is taken: a changeset its server fails or does not have, a
/// chain at no host of Mozilla's chains or that is not there, a filter its
/// server fails or asks to be left alone for, and a filter at no plain
/// path; a changeset held that no longer verifies is not taken again.
#[test]
fn what_does_not_arrive_is_said_and_takes_nothing() {
    let world = World::new();
    world.mozilla.publish(
        &World::path(&mozilla::changeset(&ONECRL)),
        Document {
            status: Some(500),
            ..Document::default()
        },
    );
    let (_, said) = world.run(NOW);
    assert!(said.contains("revocation: onecrl: fetching "), "{said}");
    assert!(said.contains("the server answered 500"), "{said}");
    assert!(
        said.contains("revocation: cert-revocations: its server has nothing at "),
        "{said}"
    );

    // Chains: one at another host, one not there.
    let world = World::new();
    let bytes = filter();
    let onecrl = onecrl_of(world.signer, before_now(100));
    let elsewhere = String::from_utf8(onecrl.clone())
        .expect("text")
        .replace("content-signature-2.cdn.mozilla.net", "chains.test");
    world.publish((elsewhere.as_bytes(), &onecrl), &[]);
    let (_, said) = world.run(NOW);
    assert!(
        said.contains("revocation: onecrl: the changeset sent is not taken: no signature"),
        "{said}"
    );
    assert!(said.contains("its chain is not at hand"), "{said}");
    world.mozilla.publish(
        &World::path(X5U),
        Document {
            status: Some(404),
            ..Document::default()
        },
    );
    world.at_mozilla(&mozilla::changeset(&ONECRL), &onecrl);
    let (_, said) = world.run(NOW + 60);
    assert!(said.contains("its chain is not at hand"), "{said}");

    // Filters: a server that fails, one that asks to be left alone, and a
    // record whose location is no plain path.
    let world = World::new();
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[]);
    let at_filter = mozilla::attachment("security-state-staging/cert-revocations/full.filter")
        .expect("an address");
    for (status, retry_after, expected) in [
        (500, None, "the server answered 500"),
        (
            503,
            Some("600"),
            "its server asked to be left alone for 10 minutes",
        ),
    ] {
        world.mozilla.publish(
            &World::path(&at_filter),
            Document {
                status: Some(status),
                retry_after: retry_after.map(str::to_owned),
                ..Document::default()
            },
        );
        let (_, said) = world.run(NOW + 3 * 3600);
        assert!(said.contains("did not arrive"), "{said}");
        assert!(said.contains(expected), "{said}");
    }
    let mut record = filter_record("full", "default", None, 1, &bytes);
    record["attachment"]["location"] = json!("../elsewhere.filter");
    let crooked = world
        .signer
        .signed(&CERT_REVOCATIONS, before_now(2), &json!([record]));
    world.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), &crooked);
    std::fs::remove_file(atomos_feeds::kept::waiting_file(
        &world.program(),
        "revocation",
    ))
    .expect("removed");
    let (_, said) = world.run(NOW + 6 * 3600);
    assert!(said.contains("its location is no plain path"), "{said}");

    // A changeset held that no longer verifies: changed in the set.
    let world = World::new();
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    assert_eq!(world.run(NOW).0, 0);
    let held = world.set().join("onecrl.json");
    let changed = String::from_utf8(std::fs::read(&held).expect("kept"))
        .expect("text")
        .replace("\"id\":\"a\"", "\"id\":\"b\"");
    std::fs::write(&held, changed).expect("written");
    // Once a publication is due: a run with nothing due asks nothing and
    // judges the list alone.
    let (_, said) = world.run(NOW + 13 * 3600);
    assert!(
        said.contains("revocation: onecrl: the changeset held is not taken again"),
        "{said}"
    );
}

/// Verifies: REQ-REVOCATION-17. Technique: partition. Oracle: specification.
/// The machine's signed collections are judged by Mozilla's production
/// root and written to the list every program reads, beside the image's
/// floor; a file a signed record names is asked at its own address; and
/// the context's description names the places.
#[test]
fn the_machine_s_context_is_the_machine_s_places() {
    let context = Context::of_the_machine(NOW, Checked::Not(Unchecked::TestAuthority));
    let signed = &context.signed;
    assert_eq!(signed.list, PathBuf::from(atomos_revocation::list::PATH));
    assert_eq!(signed.floor, PathBuf::from(atomos_revocation::list::FLOOR));
    assert_eq!(
        signed
            .root
            .as_ref()
            .expect("the root")
            .fingerprint()
            .expect("its DER"),
        Root::mozilla_production()
            .expect("the root")
            .fingerprint()
            .expect("its DER")
    );
    assert_eq!((signed.named)(X5U), X5U);
    let described = format!("{context:?}");
    for place in [
        run::DIRECTORY,
        atomos_revocation::list::PATH,
        atomos_revocation::list::FLOOR,
    ] {
        assert!(described.contains(place), "{described}");
    }
}

/// Verifies: REQ-REVOCATION-17. Technique: partition. Oracle: specification.
/// `data revocation` asks Mozilla, and with `--from` and a router's
/// address asks that router alone; `--serving` is refused with 2, said,
/// asking nobody -- every machine keeps, verifies and compiles its set
/// alike, a router's too -- as is a root that does not read; and a run
/// not given both collections says why no list is written of them.
#[test]
fn the_words_after_data_say_whom_the_run_asks() {
    let world = World::new();
    let (status, said) = World::ran(&["revocation", "--serving"], &world.context(NOW));
    assert_eq!(status, 2, "{said}");
    assert!(
        said.contains("<3>atomos-feeds: revocation: its signed collections are kept, verified"),
        "{said}"
    );
    let mut context = world.context(NOW);
    context.signed.root = Root::read_pem(b"no certificate");
    let (status, said) = World::ran(&["revocation"], &context);
    assert_eq!(status, 2);
    assert!(
        said.contains("revocation: the root its signers chain to does not read"),
        "{said}"
    );
    let mut context = world.context(NOW);
    context.rows = onecrl_alone;
    let (status, said) = World::ran(&["revocation"], &context);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains(
            "revocation: the list is written of OneCRL's and CRLite's changesets together"
        ),
        "{said}"
    );
    assert!(world.mozilla.heard().is_empty(), "nobody asked");
    assert!(world.router.heard().is_empty(), "nobody asked");

    World::ran(&["revocation"], &world.context(NOW));
    assert_ne!(paths(&world.mozilla), Vec::<String>::new());
    assert_eq!(paths(&world.router), Vec::<String>::new());
    let world = World::new();
    let address = world.router.url(ROUTED);
    World::ran(&["revocation", "--from", &address], &world.context(NOW));
    assert!(world.mozilla.heard().is_empty(), "Mozilla is never asked");
    assert!(
        paths(&world.router)
            .iter()
            .all(|path| path.starts_with(ROUTED))
    );
    assert!(!world.router.heard().is_empty(), "the router is asked");
}

/// Verifies: REQ-REVOCATION-15. Technique: scenario, fault-injection. Oracle: specification.
/// Of the chains a changeset's signatures name, the one its signature
/// verified with alone is kept -- a signature a server between added
/// leaves no file of its choosing in the set; and a filter kept that is no
/// longer the file its record names is fetched again and kept as served.
#[test]
fn the_set_keeps_the_verified_chain_alone_and_fetches_a_damaged_filter_again() {
    let world = World::new();
    let bytes = filter();
    let mut onecrl: Value =
        atomos_json::from_slice(&onecrl_of(world.signer, before_now(100))).expect("JSON");
    let other = "https://content-signature-2.cdn.mozilla.net/g/other.chain";
    onecrl["metadata"]["signatures"]
        .as_array_mut()
        .expect("the signatures")
        .push(json!({"x5u": other, "signature": "AAAA", "mode": "p384ecdsa"}));
    let onecrl = atomos_json::to_vec(&onecrl).expect("written");
    let crlite = crlite_of(world.signer, before_now(2), &[("full", &bytes)]);
    world.publish((&onecrl, &crlite), &[("full", &bytes)]);
    world.at_mozilla(other, b"a file of the server's choosing");
    let (status, said) = world.run(NOW);
    assert_eq!(status, 0, "{said}");
    assert!(!world.set().join("other.chain").exists(), "{said}");
    assert!(world.list().is_some(), "{said}");

    let attachment = world.set().join(attachment_name(&bytes));
    std::fs::write(&attachment, b"damaged").expect("written");
    let newer = crlite_of(world.signer, (NOW + 12 * 3600) * 1000, &[("full", &bytes)]);
    world.at_mozilla(&mozilla::changeset(&CERT_REVOCATIONS), &newer);
    let (status, said) = world.run(NOW + 13 * 3600);
    assert_eq!(status, 0, "{said}");
    assert_eq!(std::fs::read(&attachment).expect("kept"), bytes, "{said}");
    assert_eq!(
        world.list().expect("a list").crlite_moment(),
        Moment((NOW + 12 * 3600) * 1000)
    );
}
