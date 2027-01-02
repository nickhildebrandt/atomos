// SPDX-License-Identifier: Apache-2.0

//! The reader of requests through the signer seam (CONTRIBUTING §11d): a
//! partition over the forms a request is signed in -- in its
//! `Authorization` header, as a presigned URL, and with an `aws-chunked`
//! body without and with a signed trailer -- each verified, and its body
//! decoded, by a reader that holds no key: it asks a test double of the
//! signer, which holds the examples' key itself and records every claim
//! it is asked. What the reader asks is what the request signed, and no
//! more: one claim of the request's own signature, one for each chunk and
//! one for the trailer. The oracle of the header-signed, presigned and
//! streaming forms is AWS's documented examples; the trailer form is
//! signed here as a client holding the key signs it.
//!
//! And the invariant where it could break (class S, decision 0279): the
//! crate's own code names a secret, the secret type's crate or a MAC's key
//! in the signer's module alone, read from its sources.

mod common;

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use atomos_cryptography::digest;
use atomos_http::{Request, RequestLine};
use atomos_s3::Timestamp;
use atomos_s3::chunked::{Decoder, Limits};
use atomos_s3::signature::{
    AccessKeys, AmzDate, Body, CanonicalRequest, Claim, Credential, Signature, Signed, Signer,
    Unjudged, Verdict, Verified, canonical_request, header_line, verify,
};

use common::{ACCESS_KEY, example};

/// AWS's examples' scope.
const SCOPE: &str = "20130524/us-east-1/s3/aws4_request";

/// The signature of AWS's "Example: GET Object".
const GET_OBJECT: &str = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

/// The signature of AWS's presigned-URL example.
const PRESIGNED: &str = "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";

/// The seed of AWS's streaming example, and its chunks' signatures.
const STREAMING: [&str; 4] = [
    "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
    "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
    "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
    "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
];

/// The test double of the signer: it holds the key itself, answers as the
/// one signer that holds keys, and records every claim it is asked.
#[derive(Debug)]
struct Recording {
    /// The key.
    keys: AccessKeys,
    /// Every claim, in the order asked.
    asked: RefCell<Vec<Claim>>,
}

impl Signer for Recording {
    fn matches(&self, claim: &Claim) -> Result<Verdict, Unjudged> {
        self.asked.borrow_mut().push(claim.clone());
        self.keys.matches(claim)
    }
}

/// A head of `method` for `target` with `headers`.
fn head_of(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
    headers.iter().fold(
        Request::new(RequestLine::new(method, target).expect("a request line")),
        |head, (name, value)| head.with(name, value).expect("a field"),
    )
}

/// A form a request is signed in: its head, its body, and the claims a
/// reader that reads it asks, in their order.
struct Case {
    /// What it is.
    name: &'static str,
    /// The head.
    head: Request,
    /// The body, where it is `aws-chunked`.
    body: Option<Vec<u8>>,
    /// What each claim is over and the signature it carries.
    claims: Vec<(Signed, Signature)>,
}

/// The signature `text` writes.
fn signature(text: &str) -> Signature {
    Signature::read(text.as_bytes()).expect("a signature")
}

/// The SHA-256 of `bytes`.
fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest::standard(digest::Standard::AwsSignatureV4, bytes)
}

/// AWS's "Example: GET Object", signed in its header.
fn header_signed() -> Case {
    let canonical = "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n\nhost;range;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    Case {
        name: "header-signed",
        head: head_of(
            "GET",
            "/test.txt",
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                (
                    "x-amz-content-sha256",
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
                ("x-amz-date", "20130524T000000Z"),
                (
                    "authorization",
                    &format!(
                        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature={GET_OBJECT}"
                    ),
                ),
            ],
        ),
        body: None,
        claims: vec![(Signed::request(canonical), signature(GET_OBJECT))],
    }
}

/// AWS's presigned-URL example.
fn presigned() -> Case {
    let canonical = "GET\n/test.txt\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD";
    Case {
        name: "presigned",
        head: head_of(
            "GET",
            &format!(
                "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature={PRESIGNED}"
            ),
            &[("host", "examplebucket.s3.amazonaws.com")],
        ),
        body: None,
        claims: vec![(Signed::request(canonical), signature(PRESIGNED))],
    }
}

/// AWS's streaming example: three chunks, no trailer.
fn chunked() -> Case {
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature={}",
        STREAMING[0]
    );
    let head = head_of(
        "PUT",
        "/examplebucket/chunkObject.txt",
        &[
            ("host", "s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "66560"),
            ("content-length", "66824"),
            ("authorization", &authorization),
        ],
    );
    let canonical = "PUT\n/examplebucket/chunkObject.txt\n\ncontent-encoding:aws-chunked\ncontent-length:66824\nhost:s3.amazonaws.com\nx-amz-content-sha256:STREAMING-AWS4-HMAC-SHA256-PAYLOAD\nx-amz-date:20130524T000000Z\nx-amz-decoded-content-length:66560\nx-amz-storage-class:REDUCED_REDUNDANCY\n\ncontent-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class\nSTREAMING-AWS4-HMAC-SHA256-PAYLOAD";
    let mut body = Vec::new();
    let mut claims = vec![(Signed::request(canonical), signature(STREAMING[0]))];
    for (at, size) in [65_536, 1_024, 0].into_iter().enumerate() {
        let data = vec![b'a'; size];
        body.extend_from_slice(
            format!("{size:x};chunk-signature={}\r\n", STREAMING[at + 1]).as_bytes(),
        );
        body.extend_from_slice(&data);
        body.extend_from_slice(b"\r\n");
        claims.push((
            Signed::Chunk {
                previous: signature(STREAMING[at]),
                chunk: sha256(&data),
            },
            signature(STREAMING[at + 1]),
        ));
    }
    Case {
        name: "aws-chunked",
        head,
        body: Some(body),
        claims,
    }
}

/// A body of one chunk and a signed trailer, signed here as a client
/// holding the examples' key signs it.
fn chunked_with_trailer() -> Case {
    let keys = example();
    let credential = Credential::read(&format!("{ACCESS_KEY}/{SCOPE}")).expect("a credential");
    let date = AmzDate::read(b"20130524T000000Z").expect("a date");
    let sign = |over: &Signed| {
        keys.sign(&credential, date, over)
            .expect("signed")
            .expect("the examples' key")
    };
    let fields = [
        ("host", "s3.amazonaws.com"),
        (
            "x-amz-content-sha256",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
        ),
        ("x-amz-date", "20130524T000000Z"),
        ("x-amz-decoded-content-length", "4"),
        ("x-amz-trailer", "x-amz-checksum-crc32"),
    ];
    let lines: Vec<(&str, String)> = fields
        .iter()
        .map(|(name, value)| (*name, header_line([*value].into_iter())))
        .collect();
    let query = atomos_uri::Query::default();
    let canonical = canonical_request(&CanonicalRequest {
        method: "PUT",
        path: "/examplebucket/trailed.txt",
        query: &query,
        unsigned_parameter: None,
        headers: &lines,
        payload: "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
    })
    .expect("a canonical request");
    let request = Signed::request(&canonical);
    let seed = sign(&request);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/{SCOPE},SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer,Signature={seed}"
    );
    let mut headers = fields.to_vec();
    headers.push(("authorization", &authorization));
    let first = Signed::Chunk {
        previous: seed,
        chunk: sha256(b"data"),
    };
    let first_signature = sign(&first);
    let completion = Signed::Chunk {
        previous: first_signature,
        chunk: sha256(b""),
    };
    let completion_signature = sign(&completion);
    let trailer = Signed::Trailer {
        previous: completion_signature,
        trailer: sha256(b"x-amz-checksum-crc32:rfWBCw==\n"),
    };
    let trailer_signature = sign(&trailer);
    let body = format!(
        "4;chunk-signature={first_signature}\r\ndata\r\n0;chunk-signature={completion_signature}\r\nx-amz-checksum-crc32:rfWBCw==\r\nx-amz-trailer-signature:{trailer_signature}\r\n\r\n"
    );
    Case {
        name: "aws-chunked with a trailer",
        head: head_of("PUT", "/examplebucket/trailed.txt", &headers),
        body: Some(body.into_bytes()),
        claims: vec![
            (request, seed),
            (first, first_signature),
            (completion, completion_signature),
            (trailer, trailer_signature),
        ],
    }
}

/// What reading `case` came to: who signed it, the body's bytes handed on,
/// and its trailer's headers -- or the refusal, said.
fn read(case: &Case, signer: &Recording) -> Result<(String, Vec<u8>, usize), String> {
    let now = Timestamp::from_second(1_369_353_600).expect("the examples' time");
    let said = |error: &dyn std::error::Error| atomos_error::said(error);
    let Verified::Signed { access_key, body } =
        verify(&case.head, signer, now).map_err(|error| said(&error))?
    else {
        return Err("anonymous".to_owned());
    };
    let Body::Chunked {
        form,
        seed,
        decoded_length,
        trailers,
    } = body
    else {
        return Ok((access_key, Vec::new(), 0));
    };
    let chain = seed.map(|seed| seed.chain(signer));
    let mut decoder = Decoder::new(form, chain, decoded_length, trailers, Limits::DEFAULT)
        .map_err(|error| said(&error))?;
    let mut delivered = Vec::new();
    decoder
        .push(case.body.as_deref().unwrap_or_default(), &mut |bytes| {
            delivered.extend_from_slice(bytes);
        })
        .map_err(|error| said(&error))?;
    let trailer = decoder.finish().map_err(|error| said(&error))?;
    Ok((access_key, delivered, trailer.len()))
}

#[test]
fn every_signed_form_is_verified_through_the_seam_by_a_reader_holding_no_key() {
    // Partition: the four signed forms. Oracle: AWS's examples, and the
    // claims each form's string to sign is built of.
    for case in [
        header_signed(),
        presigned(),
        chunked(),
        chunked_with_trailer(),
    ] {
        let signer = Recording {
            keys: example(),
            asked: RefCell::new(Vec::new()),
        };
        let (access_key, delivered, trailer) = read(&case, &signer).expect(case.name);
        assert_eq!(access_key, ACCESS_KEY, "{}", case.name);
        let expected = match case.name {
            "aws-chunked" => (vec![b'a'; 66_560], 0),
            "aws-chunked with a trailer" => (b"data".to_vec(), 1),
            _ => (Vec::new(), 0),
        };
        assert_eq!((delivered, trailer), expected, "{}", case.name);
        let asked: Vec<(Signed, Signature)> = signer
            .asked
            .borrow()
            .iter()
            .map(|claim| {
                assert_eq!(
                    claim.credential.to_string(),
                    format!("{ACCESS_KEY}/{SCOPE}")
                );
                assert_eq!(claim.date.to_string(), "20130524T000000Z");
                (claim.over, claim.signature)
            })
            .collect();
        assert_eq!(asked, case.claims, "{}", case.name);
    }
}

#[test]
fn a_request_whose_string_to_sign_differs_by_a_byte_is_refused_by_the_signer() {
    // The breaker: one byte of a signed header changed -- the canonical
    // request's digest, and so the string to sign, differs -- and the
    // signer judges the signature not the request's: refused before any
    // body is read.
    for (case, changed) in [
        (header_signed(), ("range", "bytes=0-8")),
        (chunked(), ("x-amz-storage-class", "REDUCED_REDUNDANCZ")),
    ] {
        let fields = case.head.fields().iter().fold(
            Request::new(case.head.line().clone()),
            |head, field| {
                let value = if field.named(changed.0) {
                    changed.1.as_bytes()
                } else {
                    field.value()
                };
                head.with(field.name(), value).expect("a field")
            },
        );
        let case = Case {
            head: fields,
            ..case
        };
        let signer = Recording {
            keys: example(),
            asked: RefCell::new(Vec::new()),
        };
        assert_eq!(
            read(&case, &signer),
            Err("the signature does not match".to_owned()),
            "{}",
            case.name
        );
        assert_eq!(signer.asked.borrow().len(), 1);
    }
}

/// Every Rust file below `directory`, in order.
fn sources(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("a directory")
        .map(|entry| entry.expect("an entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
    found
}

/// The crate's own code in the source `text`: all of it but the test
/// module its one `#[cfg(test)]` heads, or all of it where it has none --
/// or why that cannot be told, where code of the crate's could stand
/// unread behind a test's attribute: a `#[cfg(test)]` that heads no module
/// named `tests` exactly, more than one, or code after an inline `mod
/// tests`. An out-of-line `mod tests;` ends at its `;`, and what follows
/// it is code. An inline one is read in rustfmt's form, which the format
/// stage holds the tree to: its own lines indented, its closing brace the
/// first at a line's start -- braces in its strings and characters are
/// not counted -- or, empty (`mod tests {}`), closed by the brace that
/// follows its opening one.
fn code_of(text: &str) -> Result<String, String> {
    let mut parts = text.split("#[cfg(test)]");
    let before = parts.next().unwrap_or_default();
    let Some(after) = parts.next() else {
        return Ok(before.to_owned());
    };
    if parts.next().is_some() {
        return Err("it holds more than one #[cfg(test)]".to_owned());
    }
    let after = after.trim_start();
    if let Some(rest) = after.strip_prefix("mod tests;") {
        return Ok(format!("{before}{rest}"));
    }
    let Some(module) = after.strip_prefix("mod tests {") else {
        return Err("its #[cfg(test)] heads no `mod tests`".to_owned());
    };
    let rest = if let Some(rest) = module.trim_start().strip_prefix('}') {
        rest
    } else {
        let Some(end) = module.find("\n}") else {
            return Err("its `mod tests` has no closing brace at a line's start".to_owned());
        };
        &module[end + 2..]
    };
    if rest.trim().is_empty() {
        Ok(before.to_owned())
    } else {
        Err("code follows its `mod tests`".to_owned())
    }
}

/// Whether `code` names a secret, the secret type's crate, the signing key
/// or a MAC -- the module `mac` by its word, however it is taken in
/// (`mac::Key`, `mac::{self, Key}`, `{digest, mac}`).
fn names_a_secret(code: &str) -> bool {
    code.split(|character: char| !(character.is_alphanumeric() || character == '_'))
        .any(|word| {
            [
                "SecretString",
                "atomos_secret",
                "SigningKey",
                "expose_secret",
                "mac",
            ]
            .contains(&word)
        })
}

#[test]
fn the_crate_names_a_secret_in_the_signer_s_module_alone() {
    // Class S (decision 0279), read where it could break: a secret, the
    // secret type's crate, a MAC or the signing key, named by the crate's
    // code outside its tests, is named in `signature/signer.rs` and
    // nowhere else -- so that a key put beside the reader (in `Verified`,
    // a `Body`, a `Chain` or a `Seed`) fails here. A file's tests are its
    // `tests.rs`, or the `mod tests` its one `#[cfg(test)]` heads; a file
    // with another `#[cfg(test)]` fails, its code unreadable so.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut naming = Vec::new();
    for path in sources(&root) {
        if path.file_name().is_some_and(|name| name == "tests.rs") {
            continue;
        }
        let name = path
            .strip_prefix(&root)
            .expect("below the root")
            .display()
            .to_string();
        let text = std::fs::read_to_string(&path).expect("a source");
        let code = code_of(&text).unwrap_or_else(|why| panic!("{name}: {why}"));
        if names_a_secret(&code) {
            naming.push(name);
        }
    }
    assert_eq!(naming, ["signature/signer.rs"]);
}

#[test]
fn a_source_s_code_is_read_whole_and_a_mac_however_it_is_taken_in() {
    // Breakers of the reading above: code behind a `#[cfg(test)]` that
    // heads no test module, or beside a second one, is never taken for
    // tests; a MAC's key taken in without `mac::Key` written is named.
    let helper_first = "#[cfg(test)]\npub(crate) fn for_tests() {}\n\
                        pub struct Chain { key: SecretString }\n\
                        #[cfg(test)]\nmod tests {}\n";
    assert_eq!(
        code_of(helper_first),
        Err("it holds more than one #[cfg(test)]".to_owned())
    );
    let helper_alone = "pub struct Seed;\n#[cfg(test)]\nfn for_tests() {}\n\
                        pub struct Verified { key: SecretString }\n";
    assert_eq!(
        code_of(helper_alone),
        Err("its #[cfg(test)] heads no `mod tests`".to_owned())
    );
    let tested =
        "pub struct Seed;\n\n#[cfg(test)]\nmod tests {\n    use atomos_secret::SecretString;\n}\n";
    assert_eq!(code_of(tested), Ok("pub struct Seed;\n\n".to_owned()));
    assert_eq!(code_of("#[cfg(test)]\nmod tests;\n"), Ok("\n".to_owned()));
    // An out-of-line test module ends at its `;`: what follows is code,
    // read whole.
    let declared_first = "#[cfg(test)]\nmod tests;\n\npub struct Chain { key: SecretString }\n";
    let code = code_of(declared_first).expect("read");
    assert!(names_a_secret(&code), "{code}");
    // Only the module named `tests` exactly is the tests.
    let support =
        "#[cfg(test)]\nmod tests_support {}\n\npub struct Verified { key: SecretString }\n";
    assert_eq!(
        code_of(support),
        Err("its #[cfg(test)] heads no `mod tests`".to_owned())
    );
    // Code after an inline test module is never taken for tests.
    let after_tests = "pub struct Seed;\n\n#[cfg(test)]\nmod tests {\n    fn braces() -> char {\n        '{'\n    }\n}\n\npub struct Body { key: SecretString }\n";
    assert_eq!(
        code_of(after_tests),
        Err("code follows its `mod tests`".to_owned())
    );
    // An empty test module is closed by its own brace, and the code after
    // it is never taken for tests.
    let empty_first =
        "#[cfg(test)]\nmod tests {}\n\npub struct Chain {\n    key: SecretString,\n}\n";
    assert_eq!(
        code_of(empty_first),
        Err("code follows its `mod tests`".to_owned())
    );
    assert_eq!(
        code_of("pub struct Seed;\n\n#[cfg(test)]\nmod tests {}\n"),
        Ok("pub struct Seed;\n\n".to_owned())
    );
    assert_eq!(
        code_of("#[cfg(test)]\nmod tests {\n    fn open() {"),
        Err("its `mod tests` has no closing brace at a line's start".to_owned())
    );
    for taken in [
        "use atomos_cryptography::mac::{self, Key};\nstruct Links { key: Key }",
        "use atomos_cryptography::{digest, mac};",
        "struct Links { key: mac::Key }",
    ] {
        assert!(names_a_secret(taken), "{taken}");
    }
    for clear in ["let machine = 1; // a macro", "pub struct Seed;", ""] {
        assert!(!names_a_secret(clear), "{clear}");
    }
}
