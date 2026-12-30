// SPDX-License-Identifier: Apache-2.0

//! PDF's security handlers against pdf.js's known answers
//! (`data/pdf/pdfjs-crypto-spec.txt`, pdf.js's
//! `test/unit/crypto_spec.js` as data): every password case whose password
//! SASLprep leaves as it is, the handler's revisions 3, 4, 5 and 6, and the
//! writing of revision 6 read back.

use std::collections::BTreeMap;

use atomos_cryptography::pdf::{
    Authentication, Authority, Error, FileKey, Method, PADDING, PASSWORD_MOST, Protection,
    RecipientsDigest, Revision, SEED, Standard, Undecrypted, Writing, authenticate, decrypt,
    encrypt, protect, recipients_file_key,
};

/// pdf.js's fixture's fields, by name and field.
fn pdfjs_fields() -> BTreeMap<(String, String), Vec<u8>> {
    include_str!("../data/pdf/pdfjs-crypto-spec.txt")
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

/// A field as text.
fn field_text(vectors: &BTreeMap<(String, String), Vec<u8>>, name: &str, field: &str) -> String {
    String::from_utf8(vectors[&(name.to_owned(), field.to_owned())].clone()).expect("text")
}

/// The standard handler a dictionary of the fixture describes, with the
/// file's first identifier `identifier`.
fn handler<'a>(
    vectors: &'a BTreeMap<(String, String), Vec<u8>>,
    dictionary: &str,
    identifier: &'a [u8],
) -> Standard<'a> {
    let field = |name: &str| {
        vectors
            .get(&(dictionary.to_owned(), name.to_owned()))
            .map_or(&[][..], Vec::as_slice)
    };
    let number = |name: &str| {
        field_text(vectors, dictionary, name)
            .parse::<i64>()
            .expect("a number")
    };
    Standard {
        revision: Revision::of(number("R")).expect("a revision"),
        key_length: usize::try_from(number("Length") / 8).expect("a length"),
        owner: field("O"),
        user: field("U"),
        owner_key: field("OE"),
        user_key: field("UE"),
        permissions: i32::try_from(number("P")).expect("32 bits"),
        permissions_sealed: field("Perms"),
        encrypt_metadata: true,
        identifier,
    }
}

/// The dictionaries of pdf.js's cases whose `/Perms` does not hold their
/// `/P`.
const FORGED: [&str; 2] = ["aes256IsoDict", "aes256IsoBlankDict"];

/// Verifies: REQ-PDF-216. Technique: known answers, equivalence
/// partitioning (the owner's, a user's, the empty and a wrong password;
/// revisions 3, 4, 5 and 6). Oracle: pdf.js's `crypto_spec.js`, each case's
/// expected result (`correct`, `needed`: the empty password refused,
/// `incorrect`).
#[test]
fn every_password_case_of_pdf_js_opens_or_is_refused_as_pdf_js_says() {
    let vectors = pdfjs_fields();
    let cases: Vec<String> = vectors
        .keys()
        .filter(|(name, field)| name.starts_with("case-") && field == "result")
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(cases.len(), 23);
    let mut judged = 0;
    for case in cases {
        let Some(password) = vectors.get(&(case.clone(), "password-utf8".to_owned())) else {
            // Case 08: Latin-1 read of UTF-8 bytes, a reader's question.
            continue;
        };
        let result = field_text(&vectors, &case, "result");
        // Cases 15 and 18 need SASLprep, which the syntax's handler applies.
        if case == "case-15" || case == "case-18" {
            continue;
        }
        let dictionary = field_text(&vectors, &case, "dictionary");
        let file = field_text(&vectors, &case, "file-id");
        let identifier = vectors[&(file, "id".to_owned())].clone();
        let standard = handler(&vectors, &dictionary, &identifier);
        let opened = authenticate(&standard, password).expect("judged");
        match result.as_str() {
            // pdf.js's two dictionaries of revision 6 whose `/P` (-1084)
            // is not what their `/Perms` holds (-4, decrypted apart with
            // Python's `cryptography`): pdf.js reads no `/Perms`, and
            // ISO 32000-2's Algorithm 13 refuses them -- after the right
            // key was derived, which a wrong one is refused before.
            "correct" if FORGED.contains(&dictionary.as_str()) => assert!(
                matches!(opened, Authentication::PermissionsForged),
                "{case}: {opened:?}"
            ),
            "correct" => assert!(
                matches!(opened, Authentication::Opened { .. }),
                "{case}: {opened:?}"
            ),
            "needed" | "incorrect" => {
                assert!(
                    matches!(opened, Authentication::Refused),
                    "{case}: {opened:?}"
                );
            }
            other => panic!("{case}: {other}"),
        }
        judged += 1;
    }
    assert_eq!(judged, 20);
}

/// Verifies: REQ-PDF-216. Technique: known answer. Oracle: pdf.js's
/// cases 01 and 02 (revision 5: the owner's password `owner`, the user's
/// `user`): the authority each shows.
#[test]
fn the_owner_s_password_shows_the_owner_and_the_user_s_a_user() {
    let vectors = pdfjs_fields();
    let identifier = vectors[&("fileid1".to_owned(), "id".to_owned())].clone();
    for dictionary in ["aes256Dict"] {
        let standard = handler(&vectors, dictionary, &identifier);
        for (password, expected) in [
            (&b"owner"[..], Authority::Owner),
            (b"user", Authority::User),
        ] {
            let Authentication::Opened { authority, key } =
                authenticate(&standard, password).expect("judged")
            else {
                panic!("{dictionary}");
            };
            assert_eq!(authority, expected, "{dictionary}");
            assert_eq!(key.len(), 32);
        }
    }
}

/// Verifies: REQ-PDF-217. Technique: error guessing (a forged `/P`).
/// Oracle: ISO 32000-2 Algorithm 13: `/Perms` decrypts to the permissions
/// the dictionary was written with, so a dictionary whose `/P` was raised
/// afterwards, or whose `/EncryptMetadata` was turned off, is refused.
#[test]
fn a_dictionary_whose_permissions_were_changed_afterwards_hands_out_no_key() {
    let vectors = pdfjs_fields();
    let identifier = vectors[&("fileid1".to_owned(), "id".to_owned())].clone();
    // pdf.js's case 16: revision 6, `/P` -4 as its `/Perms` holds it.
    let honest = handler(&vectors, "aes256SaslPrepDict", &identifier);
    assert!(matches!(
        authenticate(&honest, b"SaSLprep").expect("judged"),
        Authentication::Opened { .. }
    ));
    let forged = Standard {
        permissions: -1,
        ..honest
    };
    assert!(matches!(
        authenticate(&forged, b"SaSLprep").expect("judged"),
        Authentication::PermissionsForged
    ));
    let plain_metadata = Standard {
        encrypt_metadata: false,
        ..honest
    };
    assert!(matches!(
        authenticate(&plain_metadata, b"SaSLprep").expect("judged"),
        Authentication::PermissionsForged
    ));
}

/// Verifies: REQ-PDF-222. Technique: round trip. Oracle: ISO 32000-2
/// Algorithms 2.A and 13 read back what Algorithms 8 to 10 wrote: each
/// password opens with its authority, a wrong one opens nothing, and a
/// string encrypted under the key decrypts to itself under the key the
/// password gives.
#[test]
fn revision_6_s_entries_written_open_with_each_password_and_no_other() {
    let (key, protection) =
        protect("p\u{e4}ssw\u{f6}rt".as_bytes(), b"owner", -3904, true).expect("written");
    let identifier = [7; 16];
    let standard = revision_6(&protection, &identifier, true);
    let mut sealed = Vec::new();
    encrypt(&key, Writing::AesV3, b"(a string)", &mut sealed).expect("encrypted");
    for (password, expected) in [
        ("p\u{e4}ssw\u{f6}rt".as_bytes(), Authority::User),
        (b"owner", Authority::Owner),
    ] {
        let Authentication::Opened { authority, key } =
            authenticate(&standard, password).expect("judged")
        else {
            panic!("{password:?}");
        };
        assert_eq!(authority, expected);
        let mut opened = Vec::new();
        decrypt(&key, Method::AesV3, 4, 0, &sealed, &mut opened).expect("decrypted");
        assert_eq!(opened, b"(a string)");
    }
    assert!(matches!(
        authenticate(&standard, b"wrong").expect("judged"),
        Authentication::Refused
    ));
}

/// Verifies: REQ-PDF-222. Technique: error guessing (a protection whose
/// key is not fresh: one kept or drawn twice; sealing an opened document's
/// key again is ruled out by `protect`'s signature, which takes none).
/// Oracle: ISO 32000-2 section 7.5.6 (an update keeps the earlier
/// revision's encryption dictionary): each protection is a key of its own,
/// so the key the earlier entries hand out to the old password reads
/// nothing the new key encrypted, and the new entries open with the new
/// passwords alone.
#[test]
fn a_changed_password_seals_a_new_key_the_old_password_never_opens() {
    let identifier = [7; 16];
    let (_, old) = protect(b"old", b"old owner", -4, true).expect("written");
    let (new_key, new) = protect(b"new", b"new owner", -4, true).expect("written");
    let mut sealed = Vec::new();
    encrypt(&new_key, Writing::AesV3, b"(written anew)", &mut sealed).expect("encrypted");
    // Whether the key `password` opens from `entries` reads the string as
    // written; a wrong key ends in no padding, or in other bytes.
    let reads = |entries: &Protection, password: &[u8]| {
        let Authentication::Opened { key, .. } =
            authenticate(&revision_6(entries, &identifier, true), password).expect("judged")
        else {
            return false;
        };
        let mut read = Vec::new();
        decrypt(&key, Method::AesV3, 4, 0, &sealed, &mut read).is_ok() && read == b"(written anew)"
    };
    // The earlier dictionary still opens with the old password, and its
    // key reads nothing the new key encrypted.
    assert!(matches!(
        authenticate(&revision_6(&old, &identifier, true), b"old").expect("judged"),
        Authentication::Opened { .. }
    ));
    assert!(!reads(&old, b"old"));
    assert!(!reads(&old, b"old owner"));
    for refused in [&b"old"[..], b"old owner"] {
        assert!(matches!(
            authenticate(&revision_6(&new, &identifier, true), refused).expect("judged"),
            Authentication::Refused
        ));
    }
    assert!(reads(&new, b"new"));
    assert!(reads(&new, b"new owner"));
}

/// Verifies: REQ-PDF-222. Technique: boundary values (no permission, all
/// of them, the ones a writer chooses alone, and the fixed bits asked the
/// wrong way). Oracle: ISO 32000-2 Table 22 (bits 1 and 2 zero; 7, 8, 10
/// and 13 to 32 one) and ISO/TS 32004 section 5 (bit 13 set: no MAC
/// required): `/P` is written so whatever was asked, the chosen bits as
/// asked, and `/Perms` seals that `/P`.
#[test]
fn the_permissions_written_carry_table_22_s_fixed_bits() {
    let identifier = [7; 16];
    for (asked, written) in [
        (0, 0xffff_f2c0_u32),
        (-1, 0xffff_fffc),
        (-4, 0xffff_fffc),
        (-3904, 0xffff_f2c0),
        (0x0d3c, 0xffff_fffc),
        (0x0000_0003, 0xffff_f2c0),
        (i32::MIN, 0xffff_f2c0),
    ] {
        let (_, protection) = protect(b"user", b"owner", asked, true).expect("written");
        let bits = u32::from_le_bytes(protection.permissions.to_le_bytes());
        assert_eq!(bits, written, "{asked}");
        assert_eq!(bits & 0b11, 0, "{asked}: bits 1 and 2");
        assert_ne!(bits & (1 << 12), 0, "{asked}: bit 13, no MAC");
        assert!(matches!(
            authenticate(&revision_6(&protection, &identifier, true), b"user").expect("judged"),
            Authentication::Opened { .. }
        ));
        if protection.permissions != asked {
            let as_asked = Standard {
                permissions: asked,
                ..revision_6(&protection, &identifier, true)
            };
            assert!(matches!(
                authenticate(&as_asked, b"user").expect("judged"),
                Authentication::PermissionsForged
            ));
        }
    }
}

/// Verifies: REQ-PDF-223. Technique: round trip and error guessing (one
/// bit of the ciphertext flipped). Oracle: ISO/TS 32003 (a 12-byte nonce,
/// the ciphertext, a 16-byte tag; the tag refuses any change).
#[test]
fn aes_gcm_s_strings_open_as_written_and_a_changed_one_opens_nothing() {
    let key = FileKey::generate().expect("a key");
    let mut sealed = Vec::new();
    encrypt(&key, Writing::AesV4, b"stream data", &mut sealed).expect("encrypted");
    assert_eq!(sealed.len(), 12 + 11 + 16);
    let mut opened = Vec::new();
    decrypt(&key, Method::AesV4, 1, 0, &sealed, &mut opened).expect("decrypted");
    assert_eq!(opened, b"stream data");
    sealed[14] ^= 1;
    let mut refused = Vec::new();
    assert_eq!(
        decrypt(&key, Method::AesV4, 1, 0, &sealed, &mut refused),
        Err(Undecrypted)
    );
    assert_eq!(refused, b"");
    assert_eq!(
        decrypt(&key, Method::AesV4, 1, 0, &sealed[..27], &mut Vec::new()),
        Err(Undecrypted)
    );
}

/// Verifies: REQ-PDF-222. Technique: equivalence partitioning (a key of
/// revisions 2 to 4). Oracle: decision 0254 section 6: nothing older than
/// AES-256 is written.
#[test]
fn a_key_of_an_older_handler_encrypts_nothing() {
    let vectors = pdfjs_fields();
    let identifier = vectors[&("fileid1".to_owned(), "id".to_owned())].clone();
    let standard = handler(&vectors, "dict1", &identifier);
    let Authentication::Opened { key, .. } = authenticate(&standard, b"123456").expect("judged")
    else {
        panic!("dict1 opens with 123456");
    };
    assert_eq!(key.len(), 16);
    assert!(matches!(
        encrypt(&key, Writing::AesV3, b"x", &mut Vec::new()),
        Err(Error::NotAes256(16))
    ));
}

/// Verifies: REQ-PDF-225. Technique: known answer. Oracle: ISO
/// 32000-2 section 7.6.5.3 computed by hand with OpenSSL's `dgst`: SHA-1
/// over the seed, the recipients and `ff ff ff ff`, its first 16 bytes.
#[test]
fn a_public_key_handler_s_key_is_the_digest_of_seed_and_recipients() {
    let seed = [0x11; SEED];
    let key = recipients_file_key(&seed, &[b"one", b"two"], false, RecipientsDigest::Sha1, 16)
        .expect("derived");
    assert!(
        key.equals(
            &atomos_hexadecimal::decode_either_case::<Vec<u8>>("3d4cc2ff48ea75ae662fb52677bb39bb")
                .expect("hexadecimal")
        )
    );
    let longer = recipients_file_key(&seed, &[b"one", b"two"], true, RecipientsDigest::Sha256, 32)
        .expect("derived");
    assert!(
        longer.equals(
            &atomos_hexadecimal::decode_either_case::<Vec<u8>>(
                "f79cfe1a2e976eed5e835c6d813cc709b4f61fb44d914d593e27d358448e3b48"
            )
            .expect("hexadecimal")
        )
    );
    assert!(!longer.equals(&[0; 32]));
    // The length is said as the public-key handler's own, never as a
    // revision of the standard handler's, which it has none of.
    for (digest, length) in [
        (RecipientsDigest::Sha1, 4),
        (RecipientsDigest::Sha1, 21),
        (RecipientsDigest::Sha256, 33),
    ] {
        assert!(matches!(
            recipients_file_key(&seed, &[], true, digest, length),
            Err(Error::RecipientsLength(said)) if said == length
        ));
    }
    // The padding string of Algorithm 2 as the standard prints it.
    assert_eq!(
        atomos_hexadecimal::encode(PADDING),
        "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
    );
}

/// The revision 6 handler `protection` writes, its `/EncryptMetadata`
/// `encrypt_metadata`, with the file's first identifier `identifier`.
fn revision_6<'a>(
    protection: &'a Protection,
    identifier: &'a [u8],
    encrypt_metadata: bool,
) -> Standard<'a> {
    Standard {
        revision: Revision::R6,
        key_length: 32,
        owner: &protection.owner,
        user: &protection.user,
        owner_key: &protection.owner_key,
        user_key: &protection.user_key,
        permissions: protection.permissions,
        permissions_sealed: &protection.permissions_sealed,
        encrypt_metadata,
        identifier,
    }
}

/// Verifies: REQ-PDF-217. Technique: decision table (`/Perms`' byte 8,
/// `T` or `F`, against `/EncryptMetadata`, true or false). Oracle: ISO
/// 32000-2 Algorithm 13 and PDFium's reading of it: what `/Perms` says the
/// writer encrypted may not be left plain by the dictionary -- `T` under
/// `/EncryptMetadata false` is a downgrade, refused -- while `F` under a
/// dictionary that encrypts the metadata weakens nothing and opens.
#[test]
fn perms_refuses_metadata_left_plain_against_it_and_nothing_else() {
    let identifier = [7; 16];
    for (sealed_encrypted, dictionary_encrypts, opens) in [
        (true, true, true),
        (true, false, false),
        (false, false, true),
        (false, true, true),
    ] {
        let (_, protection) = protect(b"user", b"owner", -3904, sealed_encrypted).expect("written");
        let standard = revision_6(&protection, &identifier, dictionary_encrypts);
        let opened = authenticate(&standard, b"user").expect("judged");
        assert_eq!(
            matches!(opened, Authentication::Opened { .. }),
            opens,
            "/Perms {sealed_encrypted}, dictionary {dictionary_encrypts}: {opened:?}"
        );
        if !opens {
            assert!(matches!(opened, Authentication::PermissionsForged));
        }
    }
}

/// Verifies: REQ-PDF-219. Technique: boundary values (a password of 126,
/// 127, 128 and 200 bytes, and one differing at its 127th or its 128th
/// byte). Oracle: ISO 32000-2 Algorithm 2.A, step a, and Algorithms 8 and
/// 9: a password of revisions 5 to 7 is cut to its first 127 bytes, where
/// it is written and where it is checked alike, as pdf.js and qpdf cut it.
#[test]
fn a_revision_6_password_counts_by_its_first_127_bytes() {
    assert_eq!(PASSWORD_MOST, 127);
    let long: Vec<u8> = (0..200u8).map(|at| b'a' + at % 26).collect();
    let (_, protection) = protect(&long, b"owner", -3904, true).expect("written");
    let identifier = [7; 16];
    let standard = revision_6(&protection, &identifier, true);
    let opens = |password: &[u8]| {
        matches!(
            authenticate(&standard, password).expect("judged"),
            Authentication::Opened {
                authority: Authority::User,
                ..
            }
        )
    };
    let mut changed_127th = long[..127].to_vec();
    changed_127th[126] ^= 1;
    let mut changed_128th = long[..128].to_vec();
    changed_128th[127] ^= 1;
    assert!(opens(&long[..127]));
    assert!(opens(&long[..128]));
    assert!(opens(&long));
    assert!(opens(&changed_128th));
    assert!(!opens(&changed_127th));
    assert!(!opens(&long[..126]));
}

/// Verifies: REQ-PDF-219. Technique: boundary values (a password of 31,
/// 32 and 33 bytes, and one differing at its 32nd byte). Oracle: ISO
/// 32000-2 Algorithm 2, step a: a password of revisions 2 to 4 is cut to
/// 32 bytes and padded with the padding string, so pdf.js's case 19
/// password `123456` and that password padded to 32 bytes are one, and
/// a 33rd byte is never read.
#[test]
fn a_revision_3_password_counts_by_its_first_32_bytes_padded() {
    let vectors = pdfjs_fields();
    let identifier = vectors[&("fileid1".to_owned(), "id".to_owned())].clone();
    let standard = handler(&vectors, "dict1", &identifier);
    let authority = |password: &[u8]| match authenticate(&standard, password).expect("judged") {
        Authentication::Opened { authority, .. } => Some(authority),
        _ => None,
    };
    let typed = authority(b"123456").expect("pdf.js's case 19 opens");
    let mut padded = b"123456".to_vec();
    padded.extend_from_slice(&PADDING[..26]);
    assert_eq!(padded.len(), 32);
    assert_eq!(authority(&padded), Some(typed));
    let mut longer = padded.clone();
    longer.push(0x55);
    assert_eq!(authority(&longer), Some(typed));
    let mut changed_32nd = padded.clone();
    changed_32nd[31] ^= 1;
    assert_eq!(authority(&changed_32nd), None);
    assert_eq!(authority(&padded[..31]), None);
}
