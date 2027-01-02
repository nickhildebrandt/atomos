// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The verification of whole requests: AWS's documented examples as the
//! oracle of what is signed, and one request per refusal, each the
//! example changed in the one way the refusal is about.

use atomos_http::{Request, RequestLine};
use atomos_secret::SecretString;
use jiff::Timestamp;

use super::{AccessKeys, Body, Error, Streaming, Unjudged, Verified, verify};
use crate::operation::Code;

/// The access key of AWS's examples.
const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// The secret of AWS's examples.
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

/// The SHA-256 of nothing.
const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The examples' one key, held by the one signer that holds keys.
fn example() -> AccessKeys {
    AccessKeys::new([(ACCESS_KEY.to_owned(), SecretString::new(SECRET.into()))])
        .expect("the examples' key")
}

/// The time AWS's examples are signed at, 2013-05-24T00:00:00Z.
fn signed_at() -> Timestamp {
    Timestamp::from_second(1_369_353_600).expect("an instant")
}

/// A request of `method` to `target` with `headers`, as its head.
fn request(method: &str, target: &str, headers: &[(&str, &str)]) -> Request {
    headers.iter().fold(
        Request::new(RequestLine::new(method, target).expect("a request line")),
        |request, (name, value)| request.with(name, value).expect("a field"),
    )
}

/// `request` asking `target` instead, its fields as they were.
fn retargeted(request: &Request, target: &str) -> Request {
    let line = request.line().clone().targeting(target).expect("a target");
    request
        .fields()
        .iter()
        .fold(Request::new(line), |kept, field| {
            kept.with(field.name(), field.value()).expect("a field")
        })
}

/// `request` with the field `name` set to `value`: every field so named
/// left out, in any case, and the one given after the others.
fn set(request: &Request, name: &str, value: impl AsRef<[u8]>) -> Request {
    request
        .fields()
        .iter()
        .filter(|field| !field.named(name))
        .fold(Request::new(request.line().clone()), |kept, field| {
            kept.with(field.name(), field.value()).expect("a field")
        })
        .with(name, value)
        .expect("a field")
}

/// The S3 API reference's "Example: GET Object" (header signing), with
/// `change` applied to its headers.
fn get_object(change: impl FnOnce(&mut Vec<(&'static str, String)>)) -> Request {
    let mut headers = vec![
        ("host", "examplebucket.s3.amazonaws.com".to_owned()),
        ("range", "bytes=0-9".to_owned()),
        ("x-amz-content-sha256", EMPTY.to_owned()),
        ("x-amz-date", "20130524T000000Z".to_owned()),
        (
            "authorization",
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41".to_owned(),
        ),
    ];
    change(&mut headers);
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    request("GET", "/test.txt", &pairs)
}

/// The S3 API reference's presigned-URL example, its query changed by
/// `change`.
fn presigned(change: impl FnOnce(String) -> String) -> Request {
    let query = change(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404".to_owned(),
    );
    request(
        "GET",
        &format!("/test.txt?{query}"),
        &[("host", "examplebucket.s3.amazonaws.com")],
    )
}

/// What `request` is refused for, at the examples' time.
fn refusal(request: &Request) -> Error {
    verify(request, &example(), signed_at()).expect_err("refused")
}

#[test]
fn aws_s_get_object_example_is_signed_by_its_key() {
    // Oracle: the S3 API reference's "Example: GET Object".
    let verified = verify(&get_object(|_| {}), &example(), signed_at()).expect("verified");
    let Verified::Signed {
        access_key,
        body: Body::Digest(check),
    } = verified
    else {
        panic!("a signed request with a digest");
    };
    assert_eq!(access_key, ACCESS_KEY);
    assert_eq!(check.finish(), Ok(()));
}

#[test]
fn aws_s_put_object_example_is_signed_and_its_body_checked() {
    // Oracle: the S3 API reference's "Example: PUT Object": a path with a
    // `$`, a `Date` header signed beside `x-amz-date`, and the body
    // "Welcome to Amazon S3.".
    let request = request(
        "PUT",
        "/test$file.text",
        &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            (
                "x-amz-content-sha256",
                "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
            ),
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class,Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            ),
        ],
    );
    let Verified::Signed {
        body: Body::Digest(mut check),
        ..
    } = verify(&request, &example(), signed_at()).expect("verified")
    else {
        panic!("a signed request with a digest");
    };
    check.update(b"Welcome to Amazon S3.");
    assert_eq!(check.finish(), Ok(()));
}

#[test]
fn aws_s_bucket_examples_with_a_query_are_signed() {
    // Oracle: the S3 API reference's "Example: GET Bucket Lifecycle" and
    // "Example: Get Bucket (List Objects)": a bare query name, and a query
    // sorted by its names.
    for (uri, signature) in [
        (
            "/?lifecycle",
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
        ),
        (
            "/?max-keys=2&prefix=J",
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        ),
    ] {
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature={signature}"
        );
        let request = request(
            "GET",
            uri,
            &[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-date", "20130524T000000Z"),
                ("x-amz-content-sha256", EMPTY),
                ("authorization", &authorization),
            ],
        );
        assert!(
            matches!(
                verify(&request, &example(), signed_at()),
                Ok(Verified::Signed { .. })
            ),
            "{uri}"
        );
    }
}

#[test]
fn aws_s_presigned_url_example_is_signed_and_its_body_unsigned() {
    // Oracle: the S3 API reference's presigned-URL example, valid for a
    // day from its signing: at its last second too.
    for now in [
        signed_at(),
        Timestamp::from_second(1_369_353_600 + 86_400).expect("an instant"),
    ] {
        let verified = verify(&presigned(|query| query), &example(), now).expect("verified");
        assert!(matches!(
            verified,
            Verified::Signed {
                body: Body::Unsigned,
                ..
            }
        ));
    }
}

#[test]
fn aws_s_streaming_example_is_signed_and_hands_its_chain_on() {
    // Oracle: the S3 API reference's "Signature Calculations for the
    // Authorization Header: Transferring Payload in Multiple Chunks",
    // whose seed signature is 4f232c43...a0a9.
    let request = request(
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
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
            ),
        ],
    );
    let Verified::Signed {
        body:
            Body::Chunked {
                form,
                seed: Some(seed),
                decoded_length,
                trailers,
            },
        ..
    } = verify(&request, &example(), signed_at()).expect("verified")
    else {
        panic!("a signed chunked body with its seed");
    };
    assert_eq!(form, Streaming::SignedChunks);
    assert_eq!(decoded_length, 66_560);
    assert_eq!(trailers, Vec::<String>::new());
    assert_eq!(
        seed.signature.to_string(),
        "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"
    );
    assert_eq!(
        seed.credential.to_string(),
        "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"
    );
    assert_eq!(seed.date.to_string(), "20130524T000000Z");
}

#[test]
fn a_request_signed_in_no_way_is_anonymous() {
    // Partition: the body's forms an unsigned request may carry
    // (s3s pull request 953 for the unsigned trailer form).
    for (header, expected) in [
        (None, "unsigned"),
        (Some("UNSIGNED-PAYLOAD"), "unsigned"),
        (Some(EMPTY), "digest"),
        (Some("STREAMING-UNSIGNED-PAYLOAD-TRAILER"), "chunked"),
    ] {
        let mut headers: Vec<(&str, &str)> = header
            .map(|value| ("x-amz-content-sha256", value))
            .into_iter()
            .collect();
        if expected == "chunked" {
            headers.push(("x-amz-decoded-content-length", "5"));
            headers.push(("x-amz-trailer", "x-amz-checksum-crc32"));
        }
        let request = request("GET", "/bucket/key", &headers);
        let Ok(Verified::Anonymous { body }) = verify(&request, &example(), signed_at()) else {
            panic!("anonymous");
        };
        let read = match body {
            Body::Unsigned => "unsigned",
            Body::Digest(_) => "digest",
            Body::Chunked {
                seed: None,
                decoded_length: 5,
                trailers,
                ..
            } if trailers == ["x-amz-checksum-crc32"] => "chunked",
            Body::Chunked { seed: None, .. } => "unread",
            Body::Chunked { seed: Some(_), .. } => "seeded",
        };
        assert_eq!(read, expected);
    }
    for form in [
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
        "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD",
    ] {
        let request = request("PUT", "/bucket/key", &[("x-amz-content-sha256", form)]);
        assert!(matches!(refusal(&request), Error::Streaming), "{form}");
    }
    let request = request("PUT", "/bucket/key", &[("x-amz-content-sha256", "nothing")]);
    assert!(matches!(refusal(&request), Error::ContentSha256(_)));
}

#[test]
fn an_authorization_header_given_twice_is_refused_never_anonymous() {
    // Partition: a repeated Authorization. Oracle: s3s pull request 934;
    // s3s 0.17.0 serves such a request anonymously.
    let request =
        get_object(|headers| headers.push(("authorization", "AWS4-HMAC-SHA256 x".to_owned())));
    assert!(matches!(refusal(&request), Error::RepeatedAuthorization));
    // The same name in another case is the same field (RFC 9110 section
    // 5.1): still given twice.
    let cased =
        get_object(|headers| headers.push(("AUTHORIZATION", "AWS4-HMAC-SHA256 x".to_owned())));
    assert!(matches!(refusal(&cased), Error::RepeatedAuthorization));
}

#[test]
fn header_names_in_any_case_are_signed_as_aws_s_canonical_request_writes_them() {
    // Oracle: the S3 API reference's "Example: GET Object", whose
    // canonical request writes every name in lower case: the same request
    // with its names as a client may write them -- capitals, upper case --
    // is signed by the same published signature.
    let request = get_object(|headers| {
        for ((name, _), written) in headers.iter_mut().zip([
            "Host",
            "RANGE",
            "X-Amz-Content-Sha256",
            "X-AMZ-DATE",
            "Authorization",
        ]) {
            *name = written;
        }
    });
    assert!(matches!(
        verify(&request, &example(), signed_at()),
        Ok(Verified::Signed { access_key, .. }) if access_key == ACCESS_KEY
    ));
}

#[test]
fn a_signed_header_given_twice_is_signed_with_its_values_in_order() {
    // Oracle: SigV4's canonical headers, as AWS's test suite's
    // `get-header-key-duplicate` writes them -- a name given more than
    // once is one line of its values in the order sent, apart by commas:
    // the GET Object example with `x-amz-meta-a` given as `one` and then
    // `two`, signed by Python's hmac and hashlib over that canonical
    // request (which reproduces the example's published signature without
    // the header). The values in the other order are another request.
    let signed = |values: [&'static str; 2]| {
        get_object(|headers| {
            headers[4].1 = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date;x-amz-meta-a,Signature=76c430762aff63a7e757e80cd6756e0ec20d8f2dc395cf4b7d4226faab439508".to_owned();
            headers.extend(values.map(|value| ("x-amz-meta-a", value.to_owned())));
        })
    };
    assert!(matches!(
        verify(&signed(["one", "two"]), &example(), signed_at()),
        Ok(Verified::Signed { .. })
    ));
    assert!(matches!(refusal(&signed(["two", "one"])), Error::Mismatch));
}

#[test]
fn an_unsigned_amz_header_is_refused() {
    // Partition: an x-amz-* header outside SignedHeaders. Oracle:
    // GHSA-94jf-pgr5-43m6 -- x-amz-copy-source, x-amz-acl or
    // x-amz-meta-* added to a signed request change what it does.
    for name in ["x-amz-copy-source", "x-amz-acl", "x-amz-meta-owner"] {
        let request = get_object(|headers| headers.push((name, "added".to_owned())));
        assert!(
            matches!(refusal(&request), Error::Unsigned(header) if header == name),
            "{name}"
        );
    }
}

#[test]
fn an_unsigned_or_repeated_host_is_refused() {
    // Partition: Host outside SignedHeaders (s3s pull request 905, here
    // always on), and Host given twice (s3s pull request 942).
    let unsigned_host = get_object(|headers| {
        headers[4].1 = headers[4]
            .1
            .replace("SignedHeaders=host;range", "SignedHeaders=range");
    });
    assert!(matches!(refusal(&unsigned_host), Error::Unsigned(header) if header == "host"));
    let request = request(
        "GET",
        "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=range&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
        &[("range", "bytes=0-9")],
    );
    assert!(matches!(refusal(&request), Error::Unsigned(header) if header == "host"));
    let repeated = get_object(|headers| headers.push(("host", "other.example".to_owned())));
    assert!(matches!(refusal(&repeated), Error::RepeatedHeader("Host")));
}

#[test]
fn ways_atomos_does_not_serve_are_refused_by_name() {
    // Partition: SigV2 in a header and in a query, a POST policy's form,
    // SigV4a, a session token, two ways at once.
    let sigv2 = get_object(|headers| {
        headers[4].1 = "AWS AKIAIOSFODNN7EXAMPLE:frJIUN8DYpKDtOLCwo//yllqDzg=".to_owned();
    });
    assert!(matches!(refusal(&sigv2), Error::SignatureVersion2));
    let sigv2_query = request(
        "GET",
        "/test.txt?AWSAccessKeyId=AKID&Expires=1&Signature=x",
        &[],
    );
    assert!(matches!(refusal(&sigv2_query), Error::SignatureVersion2));
    let form = request(
        "POST",
        "/bucket",
        &[("content-type", "multipart/form-data; boundary=x")],
    );
    assert!(matches!(refusal(&form), Error::PostPolicy));
    let plain_post = request(
        "POST",
        "/bucket?delete",
        &[("content-type", "application/xml")],
    );
    assert!(matches!(
        verify(&plain_post, &example(), signed_at()),
        Ok(Verified::Anonymous { .. })
    ));
    let ecdsa = get_object(|headers| {
        headers[4].1 = headers[4]
            .1
            .replace("AWS4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256");
    });
    assert!(matches!(refusal(&ecdsa), Error::Algorithm));
    let ecdsa_query =
        presigned(|query| query.replace("AWS4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256"));
    assert!(matches!(refusal(&ecdsa_query), Error::Algorithm));
    let ecdsa_body =
        get_object(|headers| headers[2].1 = "STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD".to_owned());
    assert!(matches!(refusal(&ecdsa_body), Error::Streaming));
    let token = get_object(|headers| headers.push(("x-amz-security-token", "token".to_owned())));
    assert!(matches!(refusal(&token), Error::SessionToken));
    let token_query = presigned(|query| format!("{query}&X-Amz-Security-Token=token"));
    assert!(matches!(refusal(&token_query), Error::SessionToken));
    let two = request(
        "GET",
        "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256",
        &[("authorization", "AWS4-HMAC-SHA256 Credential=x")],
    );
    assert!(matches!(refusal(&two), Error::TwoWays));
}

#[test]
fn a_scope_or_a_time_that_is_not_the_request_s_is_refused() {
    // Partition: the day, the region, the service; the clock's skew at
    // fifteen minutes and one second past it, either way.
    let day = get_object(|headers| headers[4].1 = headers[4].1.replace("/20130524/", "/20130525/"));
    assert!(matches!(refusal(&day), Error::Day));
    let region =
        get_object(|headers| headers[4].1 = headers[4].1.replace("us-east-1", "eu-west-1"));
    assert!(matches!(refusal(&region), Error::Region(name) if name == "eu-west-1"));
    let service = get_object(|headers| headers[4].1 = headers[4].1.replace("/s3/", "/iam/"));
    assert!(matches!(refusal(&service), Error::Service(name) if name == "iam"));
    for offset in [-900, 900] {
        let now = Timestamp::from_second(1_369_353_600 + offset).expect("an instant");
        assert!(
            verify(&get_object(|_| {}), &example(), now).is_ok(),
            "{offset}"
        );
    }
    for offset in [-901, 901] {
        let now = Timestamp::from_second(1_369_353_600 + offset).expect("an instant");
        assert!(
            matches!(
                verify(&get_object(|_| {}), &example(), now),
                Err(Error::Skewed)
            ),
            "{offset}"
        );
    }
}

#[test]
fn a_presigned_url_past_its_validity_or_from_the_future_is_refused() {
    // Boundary: one second past the day; more than fifteen minutes early.
    let late = Timestamp::from_second(1_369_353_600 + 86_401).expect("an instant");
    assert!(matches!(
        verify(&presigned(|query| query), &example(), late),
        Err(Error::Expired)
    ));
    let early = Timestamp::from_second(1_369_353_600 - 901).expect("an instant");
    assert!(matches!(
        verify(&presigned(|query| query), &example(), early),
        Err(Error::Skewed)
    ));
    let week = presigned(|query| query.replace("86400", "604801"));
    assert!(matches!(refusal(&week), Error::Presigned(_)));
}

#[test]
fn a_presigned_url_binds_the_content_header_it_comes_with() {
    // Oracle: S3 signs x-amz-content-sha256's value where a presigned
    // request carries one (s3s pull request 923): with the header the
    // example's signature no longer matches, and a streaming form is not
    // served.
    let with_digest = set(&presigned(|query| query), "x-amz-content-sha256", EMPTY);
    assert!(matches!(refusal(&with_digest), Error::Mismatch));
    let streaming = set(
        &presigned(|query| query),
        "x-amz-content-sha256",
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
    );
    assert!(matches!(refusal(&streaming), Error::Streaming));
    let malformed = set(&presigned(|query| query), "x-amz-content-sha256", "x");
    assert!(matches!(refusal(&malformed), Error::ContentSha256(_)));
}

#[test]
fn a_header_signed_request_without_its_parts_is_refused() {
    // Partition: x-amz-date missing, malformed, given twice;
    // x-amz-content-sha256 missing or malformed; a signed header missing;
    // an Authorization that is no text or not SigV4's.
    let no_date = get_object(|headers| {
        headers.remove(3);
    });
    assert!(matches!(refusal(&no_date), Error::MissingDate));
    let bad_date = get_object(|headers| headers[3].1 = "2013-05-24".to_owned());
    assert!(matches!(refusal(&bad_date), Error::Date(_)));
    let two_dates =
        get_object(|headers| headers.push(("x-amz-date", "20130524T000000Z".to_owned())));
    assert!(matches!(
        refusal(&two_dates),
        Error::RepeatedHeader("x-amz-date")
    ));
    let no_content = get_object(|headers| {
        headers.remove(2);
    });
    assert!(matches!(refusal(&no_content), Error::MissingContentSha256));
    let bad_content = get_object(|headers| headers[2].1 = "x".to_owned());
    assert!(matches!(refusal(&bad_content), Error::ContentSha256(_)));
    let no_range = get_object(|headers| {
        headers.remove(1);
    });
    assert!(matches!(refusal(&no_range), Error::SignedHeader(name) if name == "range"));
    let malformed = get_object(|headers| headers[4].1 = "AWS4-HMAC-SHA256 nothing".to_owned());
    assert!(matches!(refusal(&malformed), Error::Authorization(_)));
    let not_text = set(&get_object(|_| {}), "Authorization", b"\xff");
    assert!(matches!(refusal(&not_text), Error::AuthorizationText));
    let range_not_text = set(&get_object(|_| {}), "Range", b"bytes=\xff");
    assert!(matches!(refusal(&range_not_text), Error::SignedHeader(name) if name == "range"));
}

#[test]
fn a_signature_of_another_request_or_key_is_refused() {
    // Partition: one signed byte changed; an unknown key; a path or a
    // query that does not decode.
    let changed = get_object(|headers| headers[1].1 = "bytes=0-10".to_owned());
    assert!(matches!(refusal(&changed), Error::Mismatch));
    let unknown =
        get_object(|headers| headers[4].1 = headers[4].1.replace(ACCESS_KEY, "AKIDOTHER"));
    assert!(matches!(refusal(&unknown), Error::UnknownAccessKey));
    let bad_path = retargeted(&get_object(|_| {}), "/test%zz.txt");
    assert!(matches!(refusal(&bad_path), Error::Path(error) if error.offset == 5));
    let bad_query = request("GET", "/test.txt?a=%ff", &[]);
    assert!(matches!(refusal(&bad_query), Error::Query(error) if error.offset == 2));
    let bad_presigned = presigned(|query| query.replace("X-Amz-Expires=86400&", ""));
    assert!(matches!(refusal(&bad_presigned), Error::Presigned(_)));
}

#[test]
fn every_refusal_says_why() {
    for refusal in [
        refusal(&get_object(|headers| {
            headers.push(("authorization", "x".to_owned()));
        })),
        refusal(&get_object(|headers| {
            headers.push(("x-amz-acl", "public-read".to_owned()));
        })),
    ] {
        assert_ne!(atomos_error::said(&refusal), "");
    }
}

#[test]
fn every_refusal_is_answered_with_s3_s_code_for_it() {
    // Partition: each refusal's class. Oracle: S3's error responses -- a
    // repeated Authorization is S3's 501 NotImplemented ("A header you
    // provided implies functionality that is not implemented"), an
    // unsigned header its 403 AccessDenied ("There were headers present
    // in the request which were not signed"), a skewed time its
    // RequestTimeTooSkewed.
    let cases: Vec<(Error, Code, u16)> = vec![
        (Error::RepeatedAuthorization, Code::NotImplemented, 501),
        (Error::SignatureVersion2, Code::NotImplemented, 501),
        (Error::PostPolicy, Code::NotImplemented, 501),
        (Error::Algorithm, Code::NotImplemented, 501),
        (Error::Streaming, Code::NotImplemented, 501),
        (Error::RepeatedHeader("Host"), Code::InvalidArgument, 400),
        (Error::TwoWays, Code::InvalidArgument, 400),
        (Error::SessionToken, Code::InvalidToken, 400),
        (
            refusal(&get_object(|headers| {
                headers[4].1 = "AWS4-HMAC-SHA256 x".to_owned();
            })),
            Code::AuthorizationHeaderMalformed,
            400,
        ),
        (
            Error::AuthorizationText,
            Code::AuthorizationHeaderMalformed,
            400,
        ),
        (
            Error::Region("eu-west-1".to_owned()),
            Code::AuthorizationHeaderMalformed,
            400,
        ),
        (
            Error::Service("iam".to_owned()),
            Code::AuthorizationHeaderMalformed,
            400,
        ),
        (
            refusal(&presigned(|query| {
                query.replace("X-Amz-Expires=86400&", "")
            })),
            Code::AuthorizationQueryParametersError,
            400,
        ),
        (
            refusal(&request("GET", "/a?b=%ff", &[])),
            Code::InvalidURI,
            400,
        ),
        (
            Error::Path(atomos_uri::percent::Error { offset: 5 }),
            Code::InvalidURI,
            400,
        ),
        (Error::MissingDate, Code::AccessDenied, 403),
        (
            refusal(&get_object(|headers| headers[3].1 = "x".to_owned())),
            Code::AccessDenied,
            403,
        ),
        (Error::Expired, Code::AccessDenied, 403),
        (
            Error::Unsigned("x-amz-acl".to_owned()),
            Code::AccessDenied,
            403,
        ),
        (Error::Skewed, Code::RequestTimeTooSkewed, 403),
        (Error::MissingContentSha256, Code::InvalidRequest, 400),
        (
            refusal(&get_object(|headers| headers[2].1 = "x".to_owned())),
            Code::InvalidRequest,
            400,
        ),
        (Error::Day, Code::SignatureDoesNotMatch, 403),
        (
            Error::SignedHeader("range".to_owned()),
            Code::SignatureDoesNotMatch,
            403,
        ),
        (Error::Mismatch, Code::SignatureDoesNotMatch, 403),
        (Error::UnknownAccessKey, Code::InvalidAccessKeyId, 403),
        (
            Error::Unjudged(Unjudged::Unkeyed(
                atomos_cryptography::mac::Key::over(atomos_cryptography::digest::Sha2::Sha256, &[])
                    .expect_err("no key of no bytes"),
            )),
            Code::InternalError,
            500,
        ),
    ];
    for (refusal, code, status) in cases {
        assert_eq!(refusal.code(), code, "{refusal}");
        assert_eq!(code.status(), status, "{refusal}");
    }
}

/// The signature a client makes over `request` as `SigV4` says, with the
/// crate's own canonical request and key: the other side of what
/// [`verify`] checks, which AWS's examples hold to their documents above.
fn client_signature(
    request: &Request,
    signed: &str,
    payload: &str,
    unsigned_parameter: Option<&str>,
) -> String {
    use super::{AmzDate, CanonicalRequest, Credential, Signed, canonical_request, header_line};
    let (path, query) = request.line().origin().expect("the origin form");
    let query = atomos_uri::Query::read(query.unwrap_or("")).expect("a query");
    let lines: Vec<(&str, String)> = signed
        .split(';')
        .map(|name| {
            let values = request
                .fields()
                .all(name)
                .map(|value| std::str::from_utf8(value).expect("text"));
            (name, header_line(values))
        })
        .collect();
    let canonical = canonical_request(&CanonicalRequest {
        method: request.method(),
        path,
        query: &query,
        unsigned_parameter,
        headers: &lines,
        payload,
    })
    .expect("canonical");
    let credential = Credential::read(&format!("{ACCESS_KEY}/20130524/us-east-1/s3/aws4_request"))
        .expect("a credential");
    let date = AmzDate::read(b"20130524T000000Z").expect("a date");
    example()
        .sign(&credential, date, &Signed::request(&canonical))
        .expect("signed")
        .expect("the examples' key")
        .to_string()
}

#[test]
fn a_header_signed_request_that_commits_to_no_body_reads_its_body_unsigned() {
    // Partition: UNSIGNED-PAYLOAD in a header-signed request. Oracle:
    // SigV4 (the payload line is the header's value), signed as a client
    // signs.
    let request = request(
        "PUT",
        "/bucket/key",
        &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ],
    );
    let signed = "host;x-amz-content-sha256;x-amz-date";
    let signature = client_signature(&request, signed, "UNSIGNED-PAYLOAD", None);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/20130524/us-east-1/s3/aws4_request, SignedHeaders={signed}, Signature={signature}"
    );
    let request = request
        .with("Authorization", authorization)
        .expect("a field");
    let verified = verify(&request, &example(), signed_at()).expect("verified");
    assert!(matches!(
        verified,
        Verified::Signed {
            body: Body::Unsigned,
            ..
        }
    ));
}

#[test]
fn a_presigned_request_with_a_digest_checks_its_body_against_it() {
    // Partition: a presigned URL used with x-amz-content-sha256 naming a
    // digest (s3s pull request 923: the value is the payload line). Oracle:
    // SigV4, signed as a client signs; the body is checked at its end.
    let digest = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
    let base = "/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host";
    let unsigned = request(
        "PUT",
        base,
        &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", digest),
        ],
    );
    let signature = client_signature(&unsigned, "host", digest, Some("X-Amz-Signature"));
    let request = request(
        "PUT",
        &format!("{base}&X-Amz-Signature={signature}"),
        &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", digest),
        ],
    );
    let Verified::Signed {
        body: Body::Digest(mut check),
        ..
    } = verify(&request, &example(), signed_at()).expect("verified")
    else {
        panic!("a presigned request with a digest");
    };
    check.update(b"Welcome to Amazon S3.");
    assert_eq!(check.finish(), Ok(()));
}

#[test]
fn an_aws_chunked_body_is_bound_to_the_length_and_trailer_it_declares() {
    // Partition: x-amz-decoded-content-length missing, malformed, past 64
    // bits; x-amz-trailer malformed, declared for a form without a
    // trailer, or for a body in no aws-chunked form. Oracle: S3's
    // aws-chunked uploads, whose trailer x-amz-trailer declares.
    let chunked = |extra: &[(&'static str, &'static str)]| {
        let mut headers = vec![("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER")];
        headers.extend_from_slice(extra);
        request("PUT", "/bucket/key", &headers)
    };
    for extra in [
        &[][..],
        &[("x-amz-decoded-content-length", "")],
        &[("x-amz-decoded-content-length", "-1")],
        &[("x-amz-decoded-content-length", "18446744073709551616")],
        &[("x-amz-decoded-content-length", "123456789012345678901")],
    ] {
        assert!(
            matches!(refusal(&chunked(extra)), Error::DecodedLength),
            "{extra:?}"
        );
    }
    let undeclared = chunked(&[
        ("x-amz-decoded-content-length", "0"),
        ("x-amz-trailer", "a,a"),
    ]);
    assert!(matches!(refusal(&undeclared), Error::Trailers));
    let signature = chunked(&[
        ("x-amz-decoded-content-length", "0"),
        ("x-amz-trailer", "x-amz-trailer-signature"),
    ]);
    assert!(matches!(refusal(&signature), Error::Trailers));
    let not_text = set(
        &chunked(&[("x-amz-decoded-content-length", "0")]),
        "x-amz-trailer",
        b"\xff",
    );
    assert!(matches!(refusal(&not_text), Error::Trailers));
    let none = chunked(&[("x-amz-decoded-content-length", "0")]);
    assert!(matches!(
        verify(&none, &example(), signed_at()),
        Ok(Verified::Anonymous { body: Body::Chunked { trailers, .. } }) if trailers.is_empty()
    ));
    for content in [None, Some("UNSIGNED-PAYLOAD"), Some(EMPTY)] {
        let mut headers = vec![("x-amz-trailer", "x-amz-checksum-crc32")];
        headers.extend(content.map(|value| ("x-amz-content-sha256", value)));
        let unchunked = request("PUT", "/bucket/key", &headers);
        assert!(
            matches!(refusal(&unchunked), Error::Trailers),
            "{content:?}"
        );
    }
    let presigned_trailer = set(
        &presigned(|query| query),
        "x-amz-trailer",
        "x-amz-checksum-crc32",
    );
    // Behind a presigned URL, which signs no x-amz-trailer, the header is
    // refused first as an x-amz-* header its signature does not cover.
    assert!(matches!(
        refusal(&presigned_trailer),
        Error::Unsigned(name) if name == "x-amz-trailer"
    ));
}

#[test]
fn a_signed_form_without_a_trailer_refuses_a_declared_one() {
    // Partition: x-amz-trailer beside STREAMING-AWS4-HMAC-SHA256-PAYLOAD,
    // signed as a client signs, so that only the declaration is wrong.
    let request = request(
        "PUT",
        "/bucket/key",
        &[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("x-amz-decoded-content-length", "1"),
            ("x-amz-trailer", "x-amz-checksum-crc32"),
        ],
    );
    let signed = "host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer";
    let signature = client_signature(&request, signed, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", None);
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/20130524/us-east-1/s3/aws4_request, SignedHeaders={signed}, Signature={signature}"
    );
    let request = request
        .with("Authorization", authorization)
        .expect("a field");
    assert!(matches!(refusal(&request), Error::Trailers));
}

#[test]
fn a_target_in_absolute_form_is_refused() {
    // Partition: an absolute URI, whose authority would stand beside the
    // signed Host (RFC 9112 section 3.2.2).
    // The authority and asterisk forms ask no object (section 3.2.3,
    // 3.2.4). A path whose first segment is empty is the origin form all
    // the same, never an authority: verified, and refused only for its
    // signature.
    for (method, target) in [
        ("GET", "http://other.example/bucket/key"),
        ("CONNECT", "other.example:443"),
        ("OPTIONS", "*"),
    ] {
        let request = request(
            method,
            target,
            &[("host", "examplebucket.s3.amazonaws.com")],
        );
        assert!(
            matches!(refusal(&request), Error::AbsoluteTarget),
            "{target}"
        );
    }
    let empty_segment = retargeted(&get_object(|_| {}), "//test.txt");
    assert!(matches!(refusal(&empty_segment), Error::Mismatch));
    assert_eq!(Error::AbsoluteTarget.code(), Code::InvalidRequest);
    assert_eq!(Error::DecodedLength.code(), Code::InvalidRequest);
    assert_eq!(Error::Trailers.code(), Code::InvalidRequest);
}

#[test]
fn a_presigned_url_without_its_algorithm_is_refused_never_anonymous() {
    // Partition: the presigned example without X-Amz-Algorithm (the
    // review's finding: such a query was read as no signature at all).
    let request = presigned(|query| query.replace("X-Amz-Algorithm=AWS4-HMAC-SHA256&", ""));
    assert!(matches!(refusal(&request), Error::Presigned(_)));
}

/// Signs, as `SigV4` does, a `GET /` of AWS's `SigV4` test suite: its service
/// `service`, its time and its example secret, `headers` given as sent and
/// `query` as written.
fn test_suite_signature(query: &str, headers: &[(&str, &[&str])]) -> String {
    let query = atomos_uri::Query::read(query).expect("a query");
    let lines: Vec<(&str, String)> = headers
        .iter()
        .map(|(name, values)| (*name, super::header_line(values.iter().copied())))
        .collect();
    let canonical = super::canonical_request(&super::CanonicalRequest {
        method: "GET",
        path: "/",
        query: &query,
        unsigned_parameter: None,
        headers: &lines,
        payload: EMPTY,
    })
    .expect("a canonical request");
    let credential = super::Credential::read("AKIDEXAMPLE/20150830/us-east-1/service/aws4_request")
        .expect("a credential");
    let date = super::AmzDate::read(b"20150830T123600Z").expect("a date");
    let secret = SecretString::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into());
    AccessKeys::new([("AKIDEXAMPLE".to_owned(), secret)])
        .expect("the suite's key")
        .sign(&credential, date, &super::Signed::request(&canonical))
        .expect("a signature")
        .expect("the suite's key")
        .to_string()
}

#[test]
fn aws_s_suite_s_repeated_header_cases_are_signed_from_the_fields_as_sent() {
    // Oracle: AWS's SigV4 test suite's `get-header-key-duplicate` and
    // `get-header-value-order` (aws-sig-v4-test-suite): a name given more
    // than once -- here in its capitals, as the suite's requests write it --
    // is one canonical line of its values in the order sent, read off the
    // request's fields; each published signature also recomputed by
    // Python's hmac and hashlib before it was written here.
    for (values, published) in [
        (
            &["value2", "value2", "value1"][..],
            "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea",
        ),
        (
            &["value4", "value1", "value3", "value2"][..],
            "08c7e5a9acfcfeb3ab6b2185e75ce8b1deb5e634ec47601a50643f830c755c01",
        ),
    ] {
        let mut headers = vec![("Host", "example.amazonaws.com")];
        headers.extend(values.iter().map(|value| ("My-Header1", *value)));
        headers.push(("X-Amz-Date", "20150830T123600Z"));
        let sent = request("GET", "/", &headers);
        let repeated: Vec<&str> = sent
            .fields()
            .all("my-header1")
            .map(|value| std::str::from_utf8(value).expect("text"))
            .collect();
        assert_eq!(
            test_suite_signature(
                "",
                &[
                    ("host", &["example.amazonaws.com"][..]),
                    ("my-header1", &repeated[..]),
                    ("x-amz-date", &["20150830T123600Z"][..]),
                ],
            ),
            published
        );
    }
}

#[test]
fn aws_s_sigv4_test_suite_cases_are_signed_as_published() {
    // Oracle: AWS's SigV4 test suite (aws-sig-v4-test-suite, as aws-c-auth
    // carries it): the signatures its cases `get-vanilla`,
    // `get-vanilla-query-order-key-case` and `get-header-value-trim`
    // publish, each also recomputed by Python's hmac and hashlib before it
    // was written here. A second signer's oracle beside the S3 examples:
    // another service, a query out of order, a header's spaces collapsed.
    let host: (&str, &[&str]) = ("host", &["example.amazonaws.com"]);
    let date: (&str, &[&str]) = ("x-amz-date", &["20150830T123600Z"]);
    assert_eq!(
        test_suite_signature("", &[host, date]),
        "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    );
    assert_eq!(
        test_suite_signature("Param2=value2&Param1=value1", &[host, date]),
        "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
    );
    assert_eq!(
        test_suite_signature(
            "",
            &[
                host,
                ("my-header1", &["value1"]),
                ("my-header2", &["\"a   b   c\""]),
                date,
            ],
        ),
        "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"
    );
}

/// A signer that gives no verdict: a holder gone.
struct Gone;

impl super::Signer for Gone {
    fn matches(&self, _: &super::Claim) -> Result<super::Verdict, Unjudged> {
        Err(Unjudged::Unasked(std::io::ErrorKind::BrokenPipe.into()))
    }
}

#[test]
fn a_request_no_verdict_was_had_on_is_refused_as_the_service_s_fault() {
    // Partition: a header-signed and a presigned request, each whole, whose
    // signer answers nothing -- refused, never served, as S3's 500.
    for request in [get_object(|_| {}), presigned(|query| query)] {
        let refused = verify(&request, &Gone, signed_at()).expect_err("refused");
        assert!(
            matches!(&refused, Error::Unjudged(Unjudged::Unasked(gone)) if gone.kind() == std::io::ErrorKind::BrokenPipe),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(refused.code(), Code::InternalError);
    }
}
