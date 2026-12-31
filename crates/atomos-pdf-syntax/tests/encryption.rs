// SPDX-License-Identifier: Apache-2.0

//! Encrypted documents opened and read (ISO 32000-2 section 7.6, ISO/TS
//! 32003; roadmap M22.189): qpdf's encryptions of one document at every
//! revision read as qpdf decrypts them (`fixtures/encryption/qpdf`), pdf.js's
//! password cases (`atomos-cryptography`'s `data/pdf`), strand
//! C's two files, the one rule for "this document is encrypted", content
//! mixed encrypted and plain, and documents atomos encrypts read back.

mod common;

use std::collections::BTreeMap;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_cryptography::pdf::{self as cryptography, FileKey, Protection, Writing};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::encryption::{self, EncryptionDictionary, Handler, Unlock, Unprotected};
use atomos_pdf_syntax::object::{Array, Dictionary, Stream, String as PdfString};
use atomos_pdf_syntax::{Error, Locked, SecurityHandler};
use atomos_secret::{SecretBox, SecretString};
use proptest::prelude::{prop_assert_eq, proptest};

use common::{Place, Writer, codes, context, indexed, one_page, open, said};

/// The fixture `name` under `fixtures/encryption`.
fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/tests/fixtures/encryption/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).expect(&path)
}

/// `text` held as a password is: in secret memory.
fn secret(text: &str) -> SecretString {
    SecretString::from(text)
}

/// `data` opened with `password`.
fn unlocked(data: &[u8], password: &str) -> Result<Document, Error> {
    Document::read_unlocked(
        data.to_vec(),
        context(),
        Unlock::Password(&secret(password)),
    )
}

/// What a reader shows of the qpdf fixtures' one document: its title and
/// producer, its metadata and its page's content, each decoded.
#[derive(Debug, PartialEq, Eq)]
struct Shown {
    title: Vec<u8>,
    producer: Vec<u8>,
    metadata: Vec<u8>,
    content: Vec<u8>,
}

/// What `document` shows.
fn shown(document: &Document) -> Shown {
    let cross_reference = document.cross_reference();
    let trailer = cross_reference.trailer().expect("a trailer");
    let info = trailer.get::<Dictionary<'_>>(b"Info").expect("/Info");
    let text = |key: &[u8]| {
        info.get::<PdfString<'_>>(key)
            .map(|string| string.as_bytes().to_vec())
            .expect("a string")
    };
    let catalogue = cross_reference
        .get::<Dictionary<'_>>(cross_reference.catalogue())
        .expect("a catalogue");
    let decoded = |stream: Stream<'_>| stream.decode(document.context(), None).bytes().to_vec();
    let metadata = catalogue
        .get::<Stream<'_>>(b"Metadata")
        .map(decoded)
        .expect("metadata");
    let page = catalogue
        .get::<Dictionary<'_>>(b"Pages")
        .and_then(|pages| pages.get::<Array<'_>>(b"Kids"))
        .and_then(|kids| kids.iter::<Dictionary<'_>>().next())
        .expect("a page");
    let content = page
        .get::<Stream<'_>>(b"Contents")
        .map(decoded)
        .expect("content");
    Shown {
        title: text(b"Title"),
        producer: text(b"Producer"),
        metadata,
        content,
    }
}

/// The qpdf fixtures: each file, the user's password, and its revision.
const QPDF: [(&str, &str, u8); 9] = [
    ("r2-rc4-40", "user", 2),
    ("r3-rc4-128", "user", 3),
    ("r4-rc4-128", "user", 4),
    ("r4-aes-128", "user", 4),
    ("r4-aes-128-cleartext-metadata", "user", 4),
    ("r6-aes-256", "user", 6),
    ("r6-aes-256-empty-user", "", 6),
    ("r6-aes-256-unicode", "p\u{e4}ssw\u{f6}rd", 6),
    ("r6-aes-256-object-streams", "user", 6),
];

/// Verifies: REQ-PDF-218. Technique: differential testing (nine
/// encryptions of one document: RC4 of 40 and 128 bits, AES-128 with and
/// without its metadata encrypted, AES-256 with a password, an empty one,
/// a non-ASCII one, and its objects in an object stream). Oracle:
/// reference implementation (qpdf 12.2.0's `--decrypt` of each, read as a
/// plain document: the same title, producer, metadata and page content).
#[test]
fn every_revision_qpdf_writes_reads_as_qpdf_decrypts_it() {
    for (name, user, revision) in QPDF {
        let plain = open(&fixture(&format!("qpdf/{name}.pdf.decrypted.pdf"))).expect(name);
        let expected = shown(&plain);
        assert_eq!(expected.title, b"Plain", "{name}");
        let data = fixture(&format!("qpdf/{name}.pdf"));
        for (password, authority) in [
            (user, cryptography::Authority::User),
            ("owner", cryptography::Authority::Owner),
        ] {
            let document = unlocked(&data, password).expect(name);
            assert_eq!(shown(&document), expected, "{name} with {password:?}");
            let (handler, permissions) = document.encryption().expect("encrypted");
            let Handler::Standard(read) = handler else {
                panic!("{name}: {handler:?}");
            };
            assert_eq!(
                read,
                cryptography::Revision::of(i64::from(revision)).expect("a revision")
            );
            assert_eq!(permissions.authority, authority, "{name}");
            assert_eq!(permissions.bits, 0xffff_fffc, "{name}: /P -4");
            assert!(
                !codes(&document).contains(&Code::DecryptionFailed),
                "{name}"
            );
        }
    }
}

/// Verifies: REQ-PDF-216, REQ-PDF-219. Technique: equivalence
/// partitioning (no password, a wrong one, one the revision's form cannot
/// hold). Oracle: reference implementation (qpdf refuses
/// `wrong`, `r6-aes-256.pdf.wrong.txt`) and specification (an empty user
/// password opens without asking).
#[test]
fn a_wrong_password_opens_nothing_and_the_empty_one_only_what_it_opens() {
    assert!(
        std::string::String::from_utf8(fixture("qpdf/r6-aes-256.pdf.wrong.txt"))
            .expect("text")
            .contains("Incorrect password supplied")
    );
    for (name, user, _) in QPDF {
        let data = fixture(&format!("qpdf/{name}.pdf"));
        // A plain wrong one, one PDFDocEncoding has no code for, one
        // SASLprep prohibits: the last two tried as typed alone.
        for wrong in ["wrong", "\u{4e00}", "bell\u{7}"] {
            assert_eq!(
                unlocked(&data, wrong).err(),
                Some(Error::Locked(Locked::PasswordRefused)),
                "{name} {wrong:?}"
            );
        }
        if user.is_empty() {
            assert!(open(&data).is_ok(), "{name}");
        } else {
            assert_eq!(
                open(&data).err(),
                Some(Error::Locked(Locked::PasswordNeeded)),
                "{name}"
            );
        }
    }
}

/// pdf.js's vectors, by name and field.
fn vectors() -> BTreeMap<(std::string::String, std::string::String), Vec<u8>> {
    include_str!("../../atomos-cryptography/data/pdf/pdfjs-crypto-spec.txt")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next().expect("a name").to_owned();
            let field = fields.next().expect("a field").to_owned();
            let bytes = atomos_hexadecimal::decode_either_case::<Vec<u8>>(
                fields.next().unwrap_or_default(),
            )
            .expect("hexadecimal");
            ((name, field), bytes)
        })
        .collect()
}

/// A one-page file encrypted by pdf.js's dictionary `dictionary`, its
/// first identifier `identifier`.
fn pdfjs_file(
    vectors: &BTreeMap<(std::string::String, std::string::String), Vec<u8>>,
    dictionary: &str,
    identifier: &[u8],
) -> Vec<u8> {
    let mut entries = vec!["/Filter /Standard".to_owned()];
    for key in ["V", "R", "Length", "P"] {
        let value = &vectors[&(dictionary.to_owned(), key.to_owned())];
        entries.push(format!(
            "/{key} {}",
            std::str::from_utf8(value).expect("digits")
        ));
    }
    for key in ["O", "U", "OE", "UE", "Perms"] {
        if let Some(value) = vectors.get(&(dictionary.to_owned(), key.to_owned())) {
            entries.push(format!("/{key} <{}>", atomos_hexadecimal::encode(value)));
        }
    }
    let version = &vectors[&(dictionary.to_owned(), "V".to_owned())];
    if version.as_slice() >= b"4".as_slice() {
        let method = if version.as_slice() == b"4" {
            "AESV2"
        } else {
            "AESV3"
        };
        entries.push(format!(
            "/CF << /StdCF << /CFM /{method} >> >> /StmF /StdCF /StrF /StdCF"
        ));
    }
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(4, &format!("<< {} >>", entries.join(" ")));
    let id = atomos_hexadecimal::encode(identifier);
    indexed(
        &mut writer,
        &[1, 2, 3, 4],
        &format!("/Size 5 /Root 1 0 R /Encrypt 4 0 R /ID [<{id}> <{id}>]"),
    );
    writer.finish()
}

/// Verifies: REQ-PDF-216, REQ-PDF-219. Technique: known answers
/// (pdf.js's 23 password cases), each through a document that names its
/// dictionary. Oracle: pdf.js's `crypto_spec.js` expected results, but where
/// ISO 32000-2 decides otherwise: the three revision-6 dictionaries
/// whose `/Perms` does not hold their `/P` are refused (Algorithm 13),
/// case 18's among them, whose password matches only as typed, without
/// SASLprep; case 08 is UTF-8 misread as Latin-1, a password nobody
/// typed, refused.
#[test]
fn pdf_js_s_password_cases_open_as_iso_32000_2_decides() {
    let vectors = vectors();
    let mut judged = 0;
    for ((case, field), result) in &vectors {
        if !case.starts_with("case-") || field != "result" {
            continue;
        }
        let field_of = |name: &str| vectors[&(case.clone(), name.to_owned())].clone();
        let dictionary = std::string::String::from_utf8(field_of("dictionary")).expect("text");
        let identifier = vectors[&(
            std::string::String::from_utf8(field_of("file-id")).expect("text"),
            "id".to_owned(),
        )]
            .clone();
        let password = match vectors.get(&(case.clone(), "password-utf8".to_owned())) {
            Some(bytes) => std::string::String::from_utf8(bytes.clone()).expect("UTF-8"),
            None => field_of("password-bytes")
                .iter()
                .map(|&byte| char::from(byte))
                .collect(),
        };
        let data = pdfjs_file(&vectors, &dictionary, &identifier);
        let opened = unlocked(&data, &password);
        match (result.as_slice(), dictionary.as_str()) {
            (b"correct", "aes256IsoDict" | "aes256IsoBlankDict")
            | (b"correct-by-pdfjs-raw-fallback", "aes256SaslPrepFallbackDict") => assert_eq!(
                opened.err(),
                Some(Error::Locked(Locked::PermissionsForged)),
                "{case}"
            ),
            (b"correct", _) => {
                let document = opened.expect(case);
                assert!(
                    !codes(&document).contains(&Code::PasswordUnprepared),
                    "{case}"
                );
            }
            (b"needed", _) => assert_eq!(
                opened.err(),
                Some(Error::Locked(Locked::PasswordNeeded)),
                "{case}"
            ),
            (b"incorrect", _) => assert_eq!(
                opened.err(),
                Some(Error::Locked(Locked::PasswordRefused)),
                "{case}"
            ),
            (other, _) => panic!("{case}: {other:?}"),
        }
        judged += 1;
    }
    assert_eq!(judged, 23);
}

/// Verifies: REQ-PDF-224. Technique: specification-based (strand C's
/// two decryption corner cases of pdf.js's test set). Oracle: reference
/// implementation and specification: `auth-event-ef-open.pdf` encrypts its
/// embedded file alone (`/StmF` and `/StrF` `/Identity`, `/EFF` under
/// `/EFOpen`), so it opens without a password, as qpdf and pdf.js open it,
/// and its embedded file stays closed, said; `bug1782186.pdf`, revision 4
/// with AES-128 streams, plain strings and `/EncryptMetadata false`, asks
/// for a password and opens with the one pdf.js's test manifest gives it,
/// `Hello` (the user's and the owner's alike).
#[test]
fn strand_c_s_two_files_open_as_their_encryption_allows() {
    let document = open(&fixture("pdfjs/auth-event-ef-open.pdf")).expect("opened");
    assert!(document.page_count() >= 1);
    assert!(document.encryption().is_some());
    let data = fixture("pdfjs/bug1782186.pdf");
    assert_eq!(
        open(&data).err(),
        Some(Error::Locked(Locked::PasswordNeeded))
    );
    let document = unlocked(&data, "Hello").expect("opened");
    assert!(document.page_count() >= 1);
    let (_, permissions) = document.encryption().expect("encrypted");
    assert_eq!(permissions.authority, cryptography::Authority::Owner);
    assert!(!codes(&document).contains(&Code::DecryptionFailed));
    let document = open(&fixture("pdfjs/auth-event-ef-open.pdf")).expect("opened");
    let cross_reference = document.cross_reference();
    let embedded = cross_reference
        .identifiers()
        .into_iter()
        .filter_map(|identifier| cross_reference.get::<Stream<'_>>(identifier))
        .find(|stream| {
            stream
                .dictionary()
                .get::<atomos_pdf_syntax::object::Name<'_>>(b"Type")
                .as_deref()
                == Some(b"EmbeddedFile".as_slice())
        })
        .expect("an embedded file");
    let decoded = embedded.decode(document.context(), None);
    assert_eq!(decoded.bytes(), b"");
    assert!(codes(&document).contains(&Code::DecryptionFailed));
}

/// Verifies: REQ-PDF-219. Technique: error guessing (a document whose
/// writer took the password's UTF-8 as typed, without SASLprep, as qpdf 12
/// and pdf.js's case 18 do). Oracle: specification of the requirement: the
/// password as typed opens it where its SASLprep form does not, and that
/// is said; one SASLprep leaves as it is opens without a word.
#[test]
fn a_password_written_without_saslprep_opens_as_typed_and_is_said() {
    let typed = "pass\u{ad}word";
    let (data, _) = encrypted_file_with(Writing::AesV3, typed.as_bytes(), b"t", b"BT ET");
    let document = unlocked(&data, typed).expect("opened as typed");
    assert!(codes(&document).contains(&Code::PasswordUnprepared));
    assert_eq!(
        unlocked(&data, "password").err(),
        Some(Error::Locked(Locked::PasswordRefused))
    );
    let document = unlocked(&data, "owner").expect("opened");
    assert!(!codes(&document).contains(&Code::PasswordUnprepared));
}

/// A one-page file encrypted by revision 2 (qpdf's), with an update after
/// it whose trailer `trailer` replaces the original's.
fn updated(trailer: &str) -> Vec<u8> {
    let mut data = fixture("qpdf/r2-rc4-40.pdf");
    let start = data.len();
    data.extend_from_slice(b"20 0 obj\n(update)\nendobj\n");
    let table = data.len();
    let tail = data
        .windows(b"startxref".len())
        .rposition(|window| window == b"startxref")
        .and_then(|at| std::str::from_utf8(&data[at + b"startxref".len()..start]).ok())
        .expect("the original's startxref");
    let previous = tail
        .split_whitespace()
        .next()
        .expect("the original's startxref")
        .to_owned();
    data.extend_from_slice(
        format!(
            "xref\n20 1\n{start:010} 00000 n \ntrailer\n<< {trailer} /Prev {previous} >>\nstartxref\n{table}\n%%EOF\n"
        )
        .as_bytes(),
    );
    data
}

/// Verifies: REQ-PDF-220. Technique: error guessing (an update whose
/// trailer leaves out `/Encrypt`). Oracle: specification (ISO 32000-2
/// section 7.5.6: an update's trailer repeats its predecessor's entries;
/// the encryption module's one rule: any trailer whose `/Encrypt` is a
/// dictionary makes the document encrypted): the original's strings are
/// decrypted with its key, never read as stored.
#[test]
fn an_update_without_encrypt_leaves_its_original_encrypted() {
    let original = open(&fixture("qpdf/r2-rc4-40.pdf.decrypted.pdf")).expect("plain");
    let data = updated("/Size 21 /Root 1 0 R /Info 2 0 R");
    assert_eq!(
        open(&data).err(),
        Some(Error::Locked(Locked::PasswordNeeded))
    );
    let document = unlocked(&data, "user").expect("opened");
    assert_eq!(shown(&document), shown(&original));
}

/// Verifies: REQ-PDF-220. Technique: equivalence partitioning
/// (`/Encrypt` null, a reference to no object, a number). Oracle:
/// specification (ISO 32000-2 section 7.3.10: a reference to no object is
/// null; null encrypts nothing, said; anything else is no encryption
/// dictionary and refuses the document) and reference implementation (qpdf
/// opens the dangling reference's file).
#[test]
fn an_encrypt_of_null_encrypts_nothing_and_says_so() {
    for value in ["null", "99 0 R"] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        indexed(
            &mut writer,
            &[1, 2, 3],
            &format!("/Size 4 /Root 1 0 R /Encrypt {value}"),
        );
        let document = open(&writer.finish()).expect(value);
        assert!(document.encryption().is_none(), "{value}");
        assert!(codes(&document).contains(&Code::EncryptionNull), "{value}");
    }
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    indexed(&mut writer, &[1, 2, 3], "/Size 4 /Root 1 0 R /Encrypt 42");
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::Other))
    );
}

/// What the documents atomos encrypts hold, written as a file: its title,
/// its page's content and, as objects 6 and 7, a stream plain by its own
/// crypt filter and a string that is no ciphertext.
fn encrypted_file(method: Writing, title: &[u8], content: &[u8]) -> (Vec<u8>, FileKey) {
    encrypted_file_by(method, "user", "owner", title, content)
}

/// As [`encrypted_file`], opened by the passwords `user` and `owner`.
fn encrypted_file_by(
    method: Writing,
    user: &str,
    owner: &str,
    title: &[u8],
    content: &[u8],
) -> (Vec<u8>, FileKey) {
    let (key, protection) =
        encryption::protect(&secret(user), &secret(owner), -3904, true).expect("written");
    sealed_file(method, key, &protection, title, content)
}

/// As [`encrypted_file`], the user's password the bytes `user` as they
/// are, without SASLprep: as a writer that skips it writes them.
fn encrypted_file_with(
    method: Writing,
    user: &[u8],
    title: &[u8],
    content: &[u8],
) -> (Vec<u8>, FileKey) {
    let (key, protection) = cryptography::protect(user, b"owner", -3904, true).expect("written");
    sealed_file(method, key, &protection, title, content)
}

/// The test document encrypted under `key` with `protection`'s entries.
fn sealed_file(
    method: Writing,
    key: FileKey,
    protection: &Protection,
    title: &[u8],
    content: &[u8],
) -> (Vec<u8>, FileKey) {
    sealed_file_listing(
        method,
        key,
        protection,
        title,
        content,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
    )
}

/// The test document as [`sealed_file`] writes it, its table listing the
/// objects `listed` alone: object 8, the encryption dictionary, is in the
/// file whether listed or not. Object 9 is a plain stream that says it is
/// a cross-reference stream, which no section of the file is.
fn sealed_file_listing(
    method: Writing,
    key: FileKey,
    protection: &Protection,
    title: &[u8],
    content: &[u8],
    listed: &[u32],
) -> (Vec<u8>, FileKey) {
    let mut writer = Writer::new("2.0");
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(
        3,
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
    );
    writer.stream(4, "", &sealed(&key, method, content));
    writer.object(
        5,
        &format!(
            "<< /Title <{}> >>",
            atomos_hexadecimal::encode(sealed(&key, method, title))
        ),
    );
    writer.stream(
        6,
        "/Filter /Crypt /DecodeParms << /Name /Identity >>",
        b"plain beside encrypted",
    );
    writer.object(7, "<< /Injected (plain text) >>");
    writer.object(8, &dictionary_of(method, protection));
    writer.stream(9, "/Type /XRef", b"plain as a cross-reference stream");
    indexed(
        &mut writer,
        listed,
        "/Size 10 /Root 1 0 R /Info 5 0 R /Encrypt 8 0 R /ID [<00112233> <00112233>]",
    );
    (writer.finish(), key)
}

/// `plain` encrypted by `method` under `key`.
fn sealed(key: &FileKey, method: Writing, plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cryptography::encrypt(key, method, plain, &mut out).expect("encrypted");
    out
}

/// A file key and revision 6's entries sealing it for the passwords
/// `user` and `owner`.
fn protected() -> (FileKey, Protection) {
    encryption::protect(&secret("user"), &secret("owner"), -3904, true).expect("sealed")
}

/// The title of the document's information dictionary, object 5.
fn title_of(document: &Document) -> Option<Vec<u8>> {
    document
        .cross_reference()
        .get::<Dictionary<'_>>(common::identifier(5))?
        .get::<PdfString<'_>>(b"Title")
        .map(|title| title.as_bytes().to_vec())
}

/// The encryption dictionary of `method` with `protection`'s entries.
fn dictionary_of(method: Writing, protection: &Protection) -> std::string::String {
    let (version, revision, filter) = match method {
        Writing::AesV3 => (5, 6, "AESV3"),
        Writing::AesV4 => (6, 7, "AESV4"),
    };
    format!(
        "<< /Filter /Standard /V {version} /R {revision} /Length 256 /P {} \
         /O <{}> /U <{}> /OE <{}> /UE <{}> /Perms <{}> \
         /CF << /StdCF << /CFM /{filter} /Length 32 >> >> /StmF /StdCF /StrF /StdCF >>",
        protection.permissions,
        atomos_hexadecimal::encode(protection.owner),
        atomos_hexadecimal::encode(protection.user),
        atomos_hexadecimal::encode(protection.owner_key),
        atomos_hexadecimal::encode(protection.user_key),
        atomos_hexadecimal::encode(protection.permissions_sealed),
    )
}

/// Verifies: REQ-PDF-222. Technique: round trip and error guessing (a
/// password changed: the document written anew under the new protection,
/// and, as a wrong writer would, the new entries alone appended to the
/// old file as an update). Oracle: ISO 32000-2 section 7.5.6 (an update
/// keeps the earlier revision's encryption dictionary): the new passwords
/// open the document written anew and read what the old ones read, the
/// old ones open it not at all (the round trip); and the new protection's
/// key is never the document's own, so an update holding the new entries
/// alone reads none of the old content -- the half that a key reused by
/// `protect` would turn red.
#[test]
fn a_changed_password_writes_the_document_anew_and_the_old_one_opens_nothing() {
    let (data, _) = encrypted_file(Writing::AesV3, b"kept", b"BT ET");
    let document = unlocked(&data, "owner").expect("opened");
    let title = title_of(&document).expect("a title");
    assert_eq!(title, b"kept");
    let (anew, _) = encrypted_file_by(Writing::AesV3, "new user", "new owner", &title, b"BT ET");
    for password in ["new user", "new owner"] {
        let document = unlocked(&anew, password).expect(password);
        assert_eq!(
            title_of(&document).as_deref(),
            Some(&b"kept"[..]),
            "{password}"
        );
    }
    for password in ["user", "owner"] {
        assert_eq!(
            unlocked(&anew, password).err(),
            Some(Error::Locked(Locked::PasswordRefused)),
            "{password}"
        );
    }
    let (_, protection) =
        encryption::protect(&secret("new user"), &secret("new owner"), -3904, true)
            .expect("sealed");
    let mut updated = data.clone();
    let previous = updated
        .windows(b"startxref".len())
        .rposition(|window| window == b"startxref")
        .and_then(|at| {
            std::str::from_utf8(&updated[at + b"startxref".len()..])
                .ok()?
                .split_whitespace()
                .next()
                .map(str::to_owned)
        })
        .expect("startxref");
    let start = updated.len();
    updated.extend_from_slice(
        format!(
            "8 0 obj\n{}\nendobj\n",
            dictionary_of(Writing::AesV3, &protection)
        )
        .as_bytes(),
    );
    let table = updated.len();
    updated.extend_from_slice(
        format!(
            "xref\n8 1\n{start:010} 00000 n \ntrailer\n<< /Size 9 /Root 1 0 R /Info 5 0 R \
             /Encrypt 8 0 R /ID [<00112233> <00112233>] /Prev {previous} >>\n\
             startxref\n{table}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let document = unlocked(&updated, "new user").expect("the new entries open");
    assert_ne!(title_of(&document).as_deref(), Some(&b"kept"[..]));
}

/// Verifies: REQ-PDF-222, REQ-PDF-219. Technique: equivalence
/// partitioning (an older handler's key; passwords SASLprep refuses to
/// store: a control character, a code point Unicode 3.2 left
/// unassigned). Oracle: specification of the requirements (atomos writes
/// AES-256 alone; RFC 4013 section 2.3, RFC 3454 section 7).
#[test]
fn atomos_seals_no_older_key_and_no_password_saslprep_refuses() {
    let document = unlocked(&fixture("qpdf/r4-aes-128.pdf"), "owner").expect("opened");
    let older = document.file_key().expect("a key");
    assert!(matches!(
        cryptography::encrypt(older, Writing::AesV3, b"x", &mut Vec::new()),
        Err(cryptography::Error::NotAes256(16))
    ));
    for refused in ["bell\u{7}", "new\u{221}"] {
        assert!(matches!(
            encryption::protect(&secret(refused), &secret("owner"), -4, true),
            Err(Unprotected::Password(_))
        ));
        assert!(matches!(
            encryption::protect(&secret("user"), &secret(refused), -4, true),
            Err(Unprotected::Password(_))
        ));
    }
    assert!(encryption::protect(&secret(""), &secret("owner"), -4, true).is_ok());
}

/// Verifies: REQ-PDF-222. Technique: decision table (the user's password
/// empty or not, the owner's empty or not), and an attack: the empty
/// password, which every reader tries before it asks, opening a document
/// as its owner past the user's password. Oracle: ISO 32000-2 Algorithm
/// 2.A (the owner's password is checked first), and qpdf, which refuses
/// such a document unless told `--allow-insecure`.
#[test]
fn an_empty_owner_password_beside_a_user_s_is_refused() {
    assert!(matches!(
        encryption::protect(&secret("user"), &secret(""), -4, true),
        Err(Unprotected::OwnerEmpty)
    ));
    // A password that prepares to nothing is empty too: U+00AD is mapped
    // to nothing (RFC 3454 table B.1).
    assert!(matches!(
        encryption::protect(&secret("user"), &secret("\u{ad}"), -4, true),
        Err(Unprotected::OwnerEmpty)
    ));
    // Both empty: a document that opens for everybody, as its owner.
    assert!(encryption::protect(&secret(""), &secret(""), -4, true).is_ok());
    assert!(encryption::protect(&secret("user"), &secret("owner"), -4, true).is_ok());
}

/// Verifies: REQ-PDF-221. Technique: error guessing (the PDFex attacks'
/// two ways in: a stream plain by its own `/Crypt` filter, a plain string
/// where ciphertext belongs). Oracle: specification of the requirement:
/// the plain stream is read and said, the string that is no ciphertext is
/// left out and said.
#[test]
fn content_mixed_encrypted_and_plain_is_said() {
    let (data, _) = encrypted_file(Writing::AesV3, b"a title", b"BT ET");
    let document = unlocked(&data, "user").expect("opened");
    let cross_reference = document.cross_reference();
    let plain = cross_reference
        .get::<Stream<'_>>(common::identifier(6))
        .expect("a stream");
    assert_eq!(
        plain.decode(document.context(), None).bytes(),
        b"plain beside encrypted"
    );
    assert!(codes(&document).contains(&Code::EncryptionMixed));
    let injected = cross_reference
        .get::<Dictionary<'_>>(common::identifier(7))
        .expect("a dictionary");
    assert!(injected.get::<PdfString<'_>>(b"Injected").is_none());
    assert!(codes(&document).contains(&Code::DecryptionFailed));
    let labelled = cross_reference
        .get::<Stream<'_>>(common::identifier(9))
        .expect("a stream");
    assert_eq!(
        labelled.decode(document.context(), None).bytes(),
        b"plain as a cross-reference stream"
    );
    assert!(
        said(&document, Code::EncryptionMixed)
            .iter()
            .any(|(object, _)| *object == Some(common::identifier(9)))
    );
}

/// Verifies: REQ-PDF-221. Technique: equivalence partitioning (a
/// document whose crypt filters encrypt its streams and leave its strings
/// plain, as `bug1782186.pdf` does, and one that encrypts both). Oracle:
/// specification of the requirement: content plain by the document's own
/// filters beside encrypted content is said once at the open.
#[test]
fn crypt_filters_that_leave_strings_or_streams_plain_are_said() {
    let document = unlocked(&fixture("pdfjs/bug1782186.pdf"), "Hello").expect("opened");
    assert!(codes(&document).contains(&Code::EncryptionMixed));
    let document = unlocked(&fixture("qpdf/r6-aes-256.pdf"), "user").expect("opened");
    assert!(!codes(&document).contains(&Code::EncryptionMixed));
}

/// Verifies: REQ-PDF-220. Technique: error guessing (an encryption
/// dictionary the file's table does not list). Oracle: specification of
/// the requirement (one rule for the chain and the repair: the repair's
/// scan finds the dictionary, so the chain's reading finds it too, and
/// says the table's fault).
#[test]
fn an_encryption_dictionary_the_table_leaves_out_is_found_as_the_repair_finds_it() {
    let (key, protection) =
        encryption::protect(&secret("user"), &secret("owner"), -3904, true).expect("sealed");
    let (data, _) = sealed_file_listing(
        Writing::AesV3,
        key,
        &protection,
        b"listed",
        b"BT ET",
        &[1, 2, 3, 4, 5, 6, 7, 9],
    );
    assert_eq!(
        open(&data).err(),
        Some(Error::Locked(Locked::PasswordNeeded))
    );
    let document = unlocked(&data, "user").expect("opened");
    assert!(
        said(&document, Code::EntryOffsetWrong)
            .iter()
            .any(|(object, _)| *object == Some(common::identifier(8)))
    );
    let info = document
        .cross_reference()
        .get::<Dictionary<'_>>(common::identifier(5))
        .expect("/Info");
    let title = info.get::<PdfString<'_>>(b"Title").expect("a title");
    assert_eq!(title.as_bytes(), b"listed");
}

/// Verifies: REQ-PDF-220, REQ-PDF-218. Technique: error guessing (an
/// encryption dictionary whose `/EncryptMetadata` refers to a member of a
/// plain object stream, so that reading the dictionary would decode the
/// stream before the key is known and keep it plain; its `/P` refers to an
/// object of the file itself). Oracle: specification of the requirements:
/// nothing of an object stream is read before the encryption is decided,
/// an object at a file offset is (`/Perms` holds the `/P` read so); the
/// stream is decrypted when it is read, and plain bytes where ciphertext
/// belongs are left out and said.
#[test]
fn an_object_stream_is_never_read_before_the_key_is_known() {
    let (_, protection) =
        encryption::protect(&secret("user"), &secret("owner"), -3904, true).expect("sealed");
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    let entries = dictionary_of(Writing::AesV3, &protection);
    let planted = format!(
        "{} /EncryptMetadata 11 0 R >>",
        entries
            .strip_suffix(">>")
            .expect("a dictionary")
            .replace(&format!("/P {}", protection.permissions), "/P 14 0 R")
    );
    writer.object(8, &planted);
    writer.object(14, &protection.permissions.to_string());
    writer.object_stream(10, &[(11, "true"), (12, "(planted in plain)")]);
    let section = writer.cross_reference_stream(
        13,
        &[
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (8, Place::Written),
            (10, Place::Written),
            (
                11,
                Place::Member {
                    stream: 10,
                    member: 0,
                },
            ),
            (
                12,
                Place::Member {
                    stream: 10,
                    member: 1,
                },
            ),
            (14, Place::Written),
        ],
        "/Size 15 /Root 1 0 R /Encrypt 8 0 R /ID [<00112233> <00112233>]",
    );
    writer.end(section);
    let document = unlocked(&writer.finish(), "user").expect("opened");
    assert!(
        document
            .cross_reference()
            .get::<PdfString<'_>>(common::identifier(12))
            .is_none()
    );
    assert!(codes(&document).contains(&Code::DecryptionFailed));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-222, REQ-PDF-223. Technique: property-based
    /// round trip. Oracle: invariant (any title and any page content
    /// encrypted by revision 6, or by ISO/TS 32003's revision 7, read back
    /// as they were written, with the user's password and the owner's).
    #[test]
    fn what_atomos_encrypts_reads_back_as_it_was(
        title in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        content in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512),
        gcm in proptest::prelude::any::<bool>(),
    ) {
        let method = if gcm { Writing::AesV4 } else { Writing::AesV3 };
        let (data, _) = encrypted_file(method, &title, &content);
        for password in ["user", "owner"] {
            let document = unlocked(&data, password).expect("opened");
            let cross_reference = document.cross_reference();
            let info = cross_reference
                .get::<Dictionary<'_>>(common::identifier(5))
                .expect("/Info");
            let read = info.get::<PdfString<'_>>(b"Title").expect("a title");
            prop_assert_eq!(read.as_bytes(), title.as_slice());
            let page = cross_reference
                .get::<Stream<'_>>(common::identifier(4))
                .expect("content");
            let decoded = page.decode(document.context(), None);
            prop_assert_eq!(decoded.bytes(), content.as_slice());
        }
    }
}

/// Verifies: REQ-PDF-225. Technique: equivalence partitioning (a
/// public-key handler opened with a password). Oracle: specification
/// (section 7.6.5: a recipient's key opens it, never a password).
#[test]
fn a_public_key_handler_asks_for_a_recipient_s_key() {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(
        4,
        "<< /Filter /Adobe.PubSec /SubFilter /adbe.pkcs7.s5 /V 5 /Length 256 \
         /CF << /DefaultCryptFilter << /CFM /AESV3 /Recipients [<3082>] >> >> \
         /StmF /DefaultCryptFilter /StrF /DefaultCryptFilter >>",
    );
    indexed(
        &mut writer,
        &[1, 2, 3, 4],
        "/Size 5 /Root 1 0 R /Encrypt 4 0 R",
    );
    let data = writer.finish();
    assert_eq!(
        open(&data).err(),
        Some(Error::Locked(Locked::RecipientNeeded))
    );
    let seed = SecretBox::<[u8; cryptography::SEED]>::init_with_mut(|seed| seed.fill(7));
    let document = Document::read_unlocked(
        data,
        Context::new(
            atomos_budget::Budget::new(atomos_budget::Limits::UNLIMITED),
            atomos_pdf_syntax::context::Limits::DEFAULT,
        ),
        Unlock::Recipient {
            seed: &seed,
            permissions: 0xffff_f0c4,
        },
    )
    .expect("opened by a recipient's seed");
    let (handler, permissions) = document.encryption().expect("encrypted");
    assert_eq!(handler, Handler::PublicKey);
    assert_eq!(permissions.bits, 0xffff_f0c4);
    assert!(permissions.grants(3));
    assert!(!permissions.grants(4));
}

/// Verifies: REQ-PDF-218. Technique: equivalence partitioning (a version
/// of RC4 with a revision of AES-256 and the other way round, an undefined
/// crypt filter, AES-256's filter under RC4's version and AES-128's under
/// AES-256's, and a public-key handler of more recipients than are read).
/// Oracle: specification (ISO 32000-2 Tables 20 and 21: each version and
/// revision with its filters; the requirement: an undefined or another
/// version's filter refuses the document).
#[test]
fn a_dictionary_whose_parts_do_not_go_together_is_refused() {
    let filter =
        |method: &str| format!("/CF << /StdCF << /CFM /{method} >> >> /StmF /StdCF /StrF /StdCF");
    let many: std::string::String = (0..33).map(|_| "<3082> ").collect();
    for (entries, handler) in [
        (
            "/Filter /Standard /V 2 /R 6 /Length 128".to_owned(),
            SecurityHandler::Standard,
        ),
        (
            "/Filter /Standard /V 5 /R 4".to_owned(),
            SecurityHandler::Standard,
        ),
        (
            format!("/Filter /Standard /V 4 /R 4 {}", filter("Unheard")),
            SecurityHandler::Standard,
        ),
        (
            format!("/Filter /Standard /V 4 /R 4 {}", filter("AESV3")),
            SecurityHandler::Standard,
        ),
        (
            format!("/Filter /Standard /V 5 /R 6 {}", filter("AESV2")),
            SecurityHandler::Standard,
        ),
        (
            format!(
                "/Filter /Adobe.PubSec /SubFilter /adbe.pkcs7.s4 /V 4 /Recipients [{many}] {}",
                filter("AESV2")
            ),
            SecurityHandler::PublicKey,
        ),
    ] {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        writer.object(4, &format!("<< {entries} >>"));
        indexed(
            &mut writer,
            &[1, 2, 3, 4],
            "/Size 5 /Root 1 0 R /Encrypt 4 0 R /ID [<00112233> <00112233>]",
        );
        assert_eq!(
            open(&writer.finish()).err(),
            Some(Error::Encrypted(handler)),
            "{entries}"
        );
    }
}

/// Verifies: REQ-PDF-216. Technique: error guessing (a password or a
/// seed formatted for a log). Oracle: specification (CONTRIBUTING's rule
/// that a secret is never printed: the kind alone is shown).
#[test]
fn what_opens_a_document_never_shows_its_secret() {
    assert_eq!(format!("{:?}", Unlock::Empty), "Empty");
    assert_eq!(
        format!("{:?}", Unlock::Password(&secret("hunter2"))),
        "Password(withheld)"
    );
    let seed = SecretBox::<[u8; cryptography::SEED]>::init_with_mut(|seed| seed.fill(7));
    assert_eq!(
        format!(
            "{:?}",
            Unlock::Recipient {
                seed: &seed,
                permissions: 0
            }
        ),
        "Recipient(withheld)"
    );
}

/// Verifies: REQ-PDF-220. Technique: equivalence partitioning (`/Encrypt`
/// a dictionary in the trailer itself, a reference the table places at a
/// wrong offset, one to a member of an object stream, and one to no
/// object in a file only the repair reads). Oracle: specification (ISO
/// 32000-2 sections 7.5.7 and 7.3.10, and the one rule: a dictionary
/// however reached makes the document encrypted; a misplaced one is found
/// as the repair finds it, and said; a member of an object stream is no
/// encryption dictionary; a reference to no object is null, said).
#[test]
fn the_one_rule_reads_encrypt_however_the_file_gives_it() {
    let (_, protection) = protected();
    let dictionary = dictionary_of(Writing::AesV3, &protection);
    let identifiers = "/ID [<00112233> <00112233>]";
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    indexed(
        &mut writer,
        &[1, 2, 3],
        &format!("/Size 4 /Root 1 0 R /Encrypt {dictionary} {identifiers}"),
    );
    let data = writer.finish();
    assert_eq!(
        open(&data).err(),
        Some(Error::Locked(Locked::PasswordNeeded))
    );
    assert!(unlocked(&data, "user").is_ok());

    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.object(8, &dictionary);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (8, Place::At(9)),
        ],
        &format!("/Size 9 /Root 1 0 R /Encrypt 8 0 R {identifiers}"),
        20,
    );
    let document = unlocked(&writer.finish(), "user").expect("opened");
    assert!(
        said(&document, Code::EntryOffsetWrong)
            .iter()
            .any(|(object, _)| *object == Some(common::identifier(8)))
    );

    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.object_stream(10, &[(11, dictionary.as_str())]);
    let section = writer.cross_reference_stream(
        13,
        &[
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
            (10, Place::Written),
            (
                11,
                Place::Member {
                    stream: 10,
                    member: 0,
                },
            ),
        ],
        &format!("/Size 14 /Root 1 0 R /Encrypt 11 0 R {identifiers}"),
    );
    writer.end(section);
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::Other))
    );

    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.raw(b"trailer\n<< /Size 4 /Root 1 0 R /Encrypt 99 0 R >>\n%%EOF\n");
    let document = open(&writer.finish()).expect("repaired");
    assert!(document.encryption().is_none());
    assert!(codes(&document).contains(&Code::EncryptionNull));
}

/// Verifies: REQ-PDF-218. Technique: equivalence partitioning (a
/// signature's dictionary, a document timestamp's, and a dictionary of
/// another type, each with `/Contents`, in an encrypted document).
/// Oracle: specification (ISO 32000-2 section 7.6.2: the `/Contents` of a
/// signature dictionary is not encrypted, as the signed bytes' digest is
/// computed over it left out and it is written after the encryption;
/// every other string of the object is).
#[test]
fn a_signature_s_contents_reads_as_written_and_nothing_else_of_it() {
    let (key, protection) = protected();
    let sealed_name = atomos_hexadecimal::encode(sealed(&key, Writing::AesV3, b"signer"));
    let sealed_contents =
        atomos_hexadecimal::encode(sealed(&key, Writing::AesV3, b"not a signature"));
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.object(
        10,
        &format!(
            "<< /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 10 20 30] \
             /Name <{sealed_name}> /Contents <3082000a0102> >>"
        ),
    );
    writer.object(11, "<< /Type /DocTimeStamp /Contents <30820005aa> >>");
    writer.object(
        12,
        &format!("<< /Type /Note /Contents <{sealed_contents}> >>"),
    );
    writer.object(8, &dictionary_of(Writing::AesV3, &protection));
    indexed(
        &mut writer,
        &[1, 2, 3, 8, 10, 11, 12],
        "/Size 13 /Root 1 0 R /Encrypt 8 0 R /ID [<00112233> <00112233>]",
    );
    let document = unlocked(&writer.finish(), "user").expect("opened");
    let string = |number: u32, key: &[u8]| {
        document
            .cross_reference()
            .get::<Dictionary<'_>>(common::identifier(number))?
            .get::<PdfString<'_>>(key)
            .map(|string| string.as_bytes().to_vec())
    };
    assert_eq!(
        string(10, b"Contents").as_deref(),
        Some(&[0x30, 0x82, 0x00, 0x0a, 0x01, 0x02][..])
    );
    assert_eq!(string(10, b"Name").as_deref(), Some(&b"signer"[..]));
    assert_eq!(
        string(11, b"Contents").as_deref(),
        Some(&[0x30, 0x82, 0x00, 0x05, 0xaa][..])
    );
    assert_eq!(
        string(12, b"Contents").as_deref(),
        Some(&b"not a signature"[..])
    );
    assert!(!codes(&document).contains(&Code::DecryptionFailed));
}

/// Verifies: REQ-PDF-220. Technique: fault injection (an encryption
/// dictionary cut short, reached through the file's table and through the
/// repair). Oracle: specification (ISO 32000-2 section 7.3.10: only a
/// reference to an undefined object is null; an object the file holds
/// that does not read is something other than a dictionary, and the one
/// rule refuses the document rather than read its ciphertext as content).
#[test]
fn an_encryption_dictionary_cut_short_refuses_the_document_and_is_no_null() {
    let cut = "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <00112233";
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(8, cut);
    indexed(
        &mut writer,
        &[1, 2, 3, 8],
        "/Size 9 /Root 1 0 R /Encrypt 8 0 R /ID [<00112233> <00112233>]",
    );
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::Other))
    );

    // Without a table: the repair's scan reads the dictionary cut short
    // no further than the next object's header.
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.object(8, cut);
    writer.object(9, "<< /Producer (after the cut) >>");
    writer.raw(b"trailer\n<< /Size 10 /Root 1 0 R /Encrypt 8 0 R >>\n%%EOF\n");
    assert_eq!(
        open(&writer.finish()).err(),
        Some(Error::Encrypted(SecurityHandler::Other))
    );
}

/// Verifies: REQ-PDF-220. Technique: state transition (the chain decides
/// first, its root holds no page tree, and the repair decides again over
/// the scan's trailers, whose newest names another encryption dictionary).
/// Oracle: specification (the one rule decides by the trailers read, and
/// an encryption dictionary's strings are never encrypted, so no earlier
/// key may read them): the password opens the repaired document with the
/// newest dictionary, and its title reads under that dictionary's key.
#[test]
fn the_repair_decides_its_own_encryption_under_no_earlier_key() {
    let (_, chain) = protected();
    let (key, newest) = protected();
    let identifiers = "/ID [<00112233> <00112233>]";
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.object(
        5,
        &format!(
            "<< /Title <{}> >>",
            atomos_hexadecimal::encode(sealed(&key, Writing::AesV3, b"newest"))
        ),
    );
    writer.object(8, &dictionary_of(Writing::AesV3, &chain));
    writer.object(9, &dictionary_of(Writing::AesV3, &newest));
    indexed(
        &mut writer,
        &[1, 2, 3, 5, 8, 9],
        &format!("/Size 10 /Root 20 0 R /Encrypt 8 0 R {identifiers}"),
    );
    writer.raw(
        format!(
            "trailer\n<< /Size 10 /Root 1 0 R /Info 5 0 R /Encrypt 9 0 R {identifiers} >>\n%%EOF\n"
        )
        .as_bytes(),
    );
    let document = unlocked(&writer.finish(), "user").expect("opened");
    assert!(codes(&document).contains(&Code::CrossReferenceRebuilt));
    assert_eq!(title_of(&document).as_deref(), Some(&b"newest"[..]));
}

/// Verifies: REQ-PDF-218, REQ-PDF-221. Technique: equivalence
/// partitioning (an embedded file's stream, a stream naming a crypt
/// filter `/CF` defines as `/None`, one naming a filter `/CF` does not
/// define, and the encryption dictionary's own strings). Oracle:
/// specification (ISO 32000-2 sections 7.6.3 and 7.4.10: an embedded file
/// takes `/EFF`'s filter, `/StmF`'s where there is none; `/None` leaves
/// the stream plain, said as mixed content; a filter defined nowhere
/// decrypts nothing, its stream left out and said; the encryption
/// dictionary's strings are never encrypted).
#[test]
fn each_stream_and_string_takes_the_crypt_filter_in_force() {
    let (key, protection) = protected();
    let dictionary = dictionary_of(Writing::AesV3, &protection)
        .replace("/CF << ", "/CF << /Plain << /CFM /None >> ");
    let mut writer = Writer::new("2.0");
    one_page(&mut writer);
    writer.stream(
        4,
        "/Type /EmbeddedFile",
        &sealed(&key, Writing::AesV3, b"attached"),
    );
    writer.stream(
        5,
        "/Filter /Crypt /DecodeParms << /Name /Plain >>",
        b"plain by its filter",
    );
    writer.stream(
        6,
        "/Filter /Crypt /DecodeParms << /Name /Unheard >>",
        b"by no filter",
    );
    writer.object(8, &dictionary);
    indexed(
        &mut writer,
        &[1, 2, 3, 4, 5, 6, 8],
        "/Size 9 /Root 1 0 R /Encrypt 8 0 R /ID [<00112233> <00112233>]",
    );
    let document = unlocked(&writer.finish(), "user").expect("opened");
    let cross_reference = document.cross_reference();
    let decoded = |number| {
        cross_reference
            .get::<Stream<'_>>(common::identifier(number))
            .expect("a stream")
            .decode(document.context(), None)
            .into_bytes()
    };
    assert_eq!(decoded(4), b"attached");
    assert_eq!(decoded(5), b"plain by its filter");
    assert!(codes(&document).contains(&Code::EncryptionMixed));
    assert_eq!(decoded(6), b"");
    assert!(codes(&document).contains(&Code::DecryptionFailed));
    let own = cross_reference
        .get::<Dictionary<'_>>(common::identifier(8))
        .expect("the encryption dictionary");
    assert_eq!(
        own.get::<PdfString<'_>>(b"O")
            .map(|owner| owner.as_bytes().to_vec()),
        Some(protection.owner.to_vec())
    );
    let read = EncryptionDictionary::read(&own).expect("read");
    let shown = format!("{read:?}");
    assert!(shown.starts_with("EncryptionDictionary"), "{shown}");
    assert!(!shown.contains("owner"), "{shown}");
}

/// Verifies: REQ-PDF-223. Technique: equivalence partitioning (ISO/TS
/// 32003's revision 7, AES-GCM, beside the round-trip property that
/// draws it). Oracle: specification of the requirement: what atomos
/// encrypts so reads back as it was, with the user's password and the
/// owner's.
#[test]
fn what_atomos_encrypts_with_aes_gcm_reads_back_as_it_was() {
    let (data, _) = encrypted_file(Writing::AesV4, b"a title", b"BT ET");
    for password in ["user", "owner"] {
        let document = unlocked(&data, password).expect(password);
        assert_eq!(title_of(&document), Some(b"a title".to_vec()));
        let page = document
            .cross_reference()
            .get::<Stream<'_>>(common::identifier(4))
            .expect("content");
        assert_eq!(page.decode(document.context(), None).bytes(), b"BT ET");
    }
}

/// Verifies: REQ-PDF-218. Technique: boundary value analysis (`/Length`
/// written in bytes, 16, as some writers write it, and 41, neither bits
/// nor bytes). Oracle: reference implementation (qpdf's `--decrypt` of
/// the file, read the same) and specification (ISO 32000-2 Table 20: a
/// multiple of 8 from 40 to 128).
#[test]
fn a_key_length_in_bytes_reads_as_its_bits_and_one_of_neither_is_refused() {
    let original = open(&fixture("qpdf/r3-rc4-128.pdf.decrypted.pdf")).expect("plain");
    let mut data = fixture("qpdf/r3-rc4-128.pdf");
    let at = data
        .windows(b"/Length 128".len())
        .position(|window| window == b"/Length 128")
        .expect("/Length");
    data[at..at + 11].copy_from_slice(b"/Length 16 ");
    let document = unlocked(&data, "user").expect("opened");
    assert_eq!(shown(&document), shown(&original));
    data[at..at + 11].copy_from_slice(b"/Length 41 ");
    assert_eq!(
        unlocked(&data, "user").err(),
        Some(Error::Encrypted(SecurityHandler::Standard))
    );
}

/// Verifies: REQ-PDF-225, REQ-PDF-216. Technique: equivalence
/// partitioning (a public-key handler whose recipients are the
/// dictionary's own, one string, with RC4's version and AES-128; a
/// password handler given a recipient's seed). Oracle: specification
/// (section 7.6.5: sub-filter s4 lists its recipients in the dictionary,
/// its file key SHA-1's; a password handler takes a password alone).
#[test]
fn a_recipient_opens_a_dictionary_s_own_recipients_and_no_password_handler() {
    let seed = SecretBox::<[u8; cryptography::SEED]>::init_with_mut(|seed| seed.fill(7));
    let recipient = Unlock::Recipient {
        seed: &seed,
        permissions: 0,
    };
    let mut writer = Writer::new("1.6");
    one_page(&mut writer);
    writer.object(
        4,
        "<< /Filter /Adobe.PubSec /SubFilter /adbe.pkcs7.s4 /V 4 /Length 128 /Recipients <3082> \
         /CF << /DefaultCryptFilter << /CFM /AESV2 >> >> \
         /StmF /DefaultCryptFilter /StrF /DefaultCryptFilter >>",
    );
    indexed(
        &mut writer,
        &[1, 2, 3, 4],
        "/Size 5 /Root 1 0 R /Encrypt 4 0 R",
    );
    let document = Document::read_unlocked(writer.finish(), context(), recipient)
        .expect("opened by the dictionary's recipients");
    let (handler, _) = document.encryption().expect("encrypted");
    assert_eq!(handler, Handler::PublicKey);
    assert_eq!(
        Document::read_unlocked(fixture("qpdf/r6-aes-256.pdf"), context(), recipient).err(),
        Some(Error::Locked(Locked::PasswordNeeded))
    );
}

/// Verifies: REQ-PDF-5, REQ-PDF-218. Technique: boundary value analysis
/// (an encrypted title and page content of 16 KiB each, read with room
/// from none to more than enough, a kibibyte a step). Oracle:
/// specification of the requirements: a plaintext is held of the
/// document's budget before it is written, so each is read whole or not
/// at all, and a refusal is said.
#[test]
fn a_decryption_is_held_to_its_document_s_budget() {
    const WHOLE: u64 = 1 << 30;
    let title = vec![b't'; 16 * 1024];
    let content = vec![b'c'; 16 * 1024];
    let (data, _) = encrypted_file(Writing::AesV3, &title, &content);
    let opened = || {
        let budget = Budget::new(BudgetLimits {
            bytes: WHOLE,
            work: u64::MAX,
        });
        let document = Document::read_unlocked(
            data.clone(),
            Context::new(budget.clone(), Limits::DEFAULT),
            Unlock::Password(&secret("user")),
        )
        .expect("opened");
        (document, budget)
    };
    let leaving = |budget: &Budget, room: u64| {
        budget
            .reserve(WHOLE - budget.drawn(Resource::Bytes) - room)
            .expect("the room left")
    };
    let (mut refused, mut whole) = ([false; 2], [false; 2]);
    for room in (0..48_u64).map(|kibibytes| kibibytes * 1024) {
        let (document, budget) = opened();
        let beside = leaving(&budget, room);
        if let Some(read) = title_of(&document) {
            assert_eq!(read, title, "{room}");
            whole[0] = true;
        } else {
            assert!(codes(&document).contains(&Code::BudgetExhausted), "{room}");
            refused[0] = true;
        }
        drop(beside);
        let (document, budget) = opened();
        let page = document
            .cross_reference()
            .get::<Stream<'_>>(common::identifier(4))
            .expect("content");
        let beside = leaving(&budget, room);
        let decoded = page.decode(document.context(), None);
        if decoded.is_exhausted() {
            assert!(codes(&document).contains(&Code::BudgetExhausted), "{room}");
            refused[1] = true;
        } else {
            assert_eq!(decoded.bytes(), content.as_slice(), "{room}");
            whole[1] = true;
        }
        drop(decoded);
        drop(beside);
    }
    assert_eq!((refused, whole), ([true; 2], [true; 2]));
}

/// Verifies: REQ-PDF-9, REQ-PDF-220. Technique: boundary value analysis
/// (one trailer and many, each naming an encryption dictionary cut short,
/// so that every one is weighed, against the same trailers naming a direct
/// string of the same length, which reads no header). Oracle:
/// specification of the requirements: whether a number has a header is
/// read of the whole file once a decision, at the document's work, so the
/// work it adds is the file's headers whatever the count of trailers.
#[test]
fn a_decision_reads_the_file_s_headers_once_however_many_trailers() {
    const FILLERS: u32 = 256;
    let work = |trailers: usize, encrypt: &str| {
        let mut writer = Writer::new("1.7");
        one_page(&mut writer);
        writer.object(
            8,
            "<< /Filter /Standard /V 2 /R 3 /Length 128 /P -4 /O <00112233",
        );
        for number in 10..10 + FILLERS {
            writer.object(number, "<< /Producer (beside) >>");
        }
        let trailer = format!("trailer\n<< /Root 1 0 R /Encrypt {encrypt} >>\n");
        for _ in 0..trailers {
            writer.raw(trailer.as_bytes());
        }
        let budget = Budget::new(BudgetLimits {
            bytes: 1 << 30,
            work: u64::MAX,
        });
        let read = Document::read_unlocked(
            writer.finish(),
            Context::new(budget.clone(), Limits::DEFAULT),
            Unlock::Password(&secret("user")),
        );
        assert_eq!(read.err(), Some(Error::Encrypted(SecurityHandler::Other)));
        budget.drawn(Resource::Work)
    };
    let headers =
        |trailers: usize| i128::from(work(trailers, "8 0 R")) - i128::from(work(trailers, "(8 R)"));
    let once = headers(1);
    assert!(once >= i128::from(FILLERS), "{once}");
    // A read of the headers per trailer would add theirs 63 times over.
    let many = headers(64);
    assert!((many - once).abs() < i128::from(FILLERS), "{once} {many}");
}
