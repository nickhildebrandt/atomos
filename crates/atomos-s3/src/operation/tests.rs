// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The router, the codes and the enumerations held to S3's documentation:
//! each operation's request syntax in the Amazon S3 API Reference, its
//! error table, and the model's words.
//!
//! A request is written as a line: its method, its path (`/` the service,
//! `/bucket/key` an object, any other `/<word>` a bucket of that name),
//! its query (`-` for none, else its parameters joined by `&`, one without
//! a value written alone) and the headers it carries, by name, joined by
//! `,`.

use std::collections::BTreeSet;
use std::str::FromStr;

use atomos_http::{Request, RequestLine};
use proptest::strategy::{Just, Strategy};

use super::enumerations::{
    AnnotationDirective, ArchiveStatus, BucketCannedACL, BucketLocationConstraint, BucketNamespace,
    BucketType, BucketVersioningStatus, ChecksumAlgorithm, ChecksumMode, ChecksumType,
    DataRedundancy, EncodingType, LocationType, MFADeleteStatus, MetadataDirective,
    ObjectAttributes, ObjectCannedACL, ObjectLockLegalHoldStatus, ObjectLockMode, ObjectOwnership,
    ObjectStorageClass, OptionalObjectAttributes, Permission, ReplicationStatus, RequestCharged,
    RequestPayer, ServerSideEncryption, StorageClass, TaggingDirective, Type,
};
use super::{Binding, Code, Disposition, Location, Operation, Routed, Shape, Unknown, route};

/// The request of `method` for `path` that carries the headers `names`,
/// each with an object's address for its value.
fn head<'name>(method: &str, path: &str, names: impl IntoIterator<Item = &'name str>) -> Request {
    names.into_iter().fold(
        Request::new(RequestLine::new(method, path).expect("a request line")),
        |head, name| head.with(name, "/source-bucket/key").expect("a header"),
    )
}

/// Where the request `line` goes.
fn routed(line: &str) -> Routed {
    let mut fields = line.split(' ');
    let method = fields.next().unwrap_or_default();
    let path = fields.next().expect("a path");
    let shape = match path {
        "/" => Shape::Service,
        "/bucket/key" => Shape::Object,
        _ => Shape::Bucket(path.trim_start_matches('/')),
    };
    let query: Vec<(&str, &str)> = match fields.next() {
        None | Some("-") => Vec::new(),
        Some(query) => query
            .split('&')
            .map(|parameter| parameter.split_once('=').unwrap_or((parameter, "")))
            .collect(),
    };
    let names = fields.next().into_iter().flat_map(|names| names.split(','));
    route(&head(method, path, names), shape, &query)
}

/// Each served operation's request as the API Reference writes its
/// syntax, with no parameter an SDK need not send.
const DOCUMENTED: [(&str, &str); 29] = [
    ("ListBuckets", "GET /"),
    ("CreateBucket", "PUT /bucket"),
    ("DeleteBucket", "DELETE /bucket"),
    ("HeadBucket", "HEAD /bucket"),
    ("GetBucketLocation", "GET /bucket location"),
    ("GetBucketVersioning", "GET /bucket versioning"),
    ("GetBucketAcl", "GET /bucket acl"),
    ("PutBucketAcl", "PUT /bucket acl"),
    ("ListObjects", "GET /bucket prefix=a/"),
    ("ListObjectsV2", "GET /bucket list-type=2"),
    ("GetObject", "GET /bucket/key"),
    ("HeadObject", "HEAD /bucket/key"),
    (
        "GetObjectAttributes",
        "GET /bucket/key attributes x-amz-object-attributes",
    ),
    ("PutObject", "PUT /bucket/key"),
    ("CopyObject", "PUT /bucket/key - x-amz-copy-source"),
    ("DeleteObject", "DELETE /bucket/key"),
    ("DeleteObjects", "POST /bucket delete"),
    ("GetObjectAcl", "GET /bucket/key acl"),
    ("PutObjectAcl", "PUT /bucket/key acl"),
    ("GetObjectTagging", "GET /bucket/key tagging"),
    ("PutObjectTagging", "PUT /bucket/key tagging"),
    ("DeleteObjectTagging", "DELETE /bucket/key tagging"),
    ("CreateMultipartUpload", "POST /bucket/key uploads"),
    ("UploadPart", "PUT /bucket/key partNumber=1&uploadId=u"),
    (
        "UploadPartCopy",
        "PUT /bucket/key partNumber=1&uploadId=u x-amz-copy-source",
    ),
    ("CompleteMultipartUpload", "POST /bucket/key uploadId=u"),
    ("AbortMultipartUpload", "DELETE /bucket/key uploadId=u"),
    ("ListParts", "GET /bucket/key uploadId=u"),
    ("ListMultipartUploads", "GET /bucket uploads"),
];

/// The served operation named `word`.
fn operation(word: &str) -> Operation {
    Operation::ALL
        .into_iter()
        .find(|operation| operation.word() == word)
        .expect("an operation served")
}

/// Where the request for the served operation named `word` goes.
fn served(word: &str) -> Routed {
    Routed::Served(operation(word))
}

/// Each served operation's documented request is routed to it, and every
/// served operation is reached so, each named as the model names it once.
#[test]
fn every_served_operation_s_documented_request_is_routed_to_it() {
    for (word, line) in DOCUMENTED {
        assert_eq!(routed(line), served(word), "{line}");
    }
    let documented: BTreeSet<&str> = DOCUMENTED.iter().map(|(word, _)| *word).collect();
    let words: BTreeSet<&str> = Operation::ALL
        .iter()
        .map(|operation| operation.word())
        .collect();
    assert_eq!(documented, words);
    assert_eq!(words.len(), Operation::ALL.len());
}

/// Operations of the model atomos does not serve -- versioning, object
/// lock, policies, lifecycle, Select, the versions' listing, restores,
/// CORS, directory buckets -- refused by their names, never served as
/// another; Object Lambda's path of its own held by no rule.
#[test]
fn an_operation_atomos_does_not_serve_is_refused_by_its_name() {
    for (expected, line) in [
        ("PutBucketVersioning", "PUT /bucket versioning"),
        ("PutObjectLockConfiguration", "PUT /bucket object-lock"),
        ("PutBucketPolicy", "PUT /bucket policy"),
        ("GetBucketPolicy", "GET /bucket policy"),
        ("PutBucketLifecycleConfiguration", "PUT /bucket lifecycle"),
        ("PutObjectRetention", "PUT /bucket/key retention"),
        ("ListObjectVersions", "GET /bucket versions"),
        (
            "SelectObjectContent",
            "POST /bucket/key select&select-type=2",
        ),
        ("RestoreObject", "POST /bucket/key restore"),
        ("DeleteBucketCors", "DELETE /bucket cors"),
        ("ListDirectoryBuckets", "GET / x-id=ListDirectoryBuckets"),
    ] {
        assert_eq!(routed(line), Routed::Refused(expected), "{line}");
    }
    // A path of its own has no rule: read as a bucket's name, which S3's
    // never is, the address refuses it first.
    assert_eq!(
        routed("POST /WriteGetObjectResponse - x-amz-request-route,x-amz-request-token"),
        Routed::Unrouted
    );
}

/// Partition of the rules no tag tells apart -- an object's PUT by its
/// copy source and its part, an object's GET and DELETE by an upload, a
/// bucket's GET by its listing's type -- each class one request; a tag
/// wins over what an untagged rule requires; and a tagged rule holds
/// without the members its input requires, whose absence is its own
/// refusal, never another operation's request.
#[test]
fn the_rules_of_one_path_are_told_apart_by_what_their_inputs_require() {
    for (expected, line) in [
        ("PutObject", "PUT /bucket/key partNumber=1"),
        ("CopyObject", "PUT /bucket/key uploadId=u x-amz-copy-source"),
        ("GetObject", "GET /bucket/key partNumber=1"),
        ("ListObjects", "GET /bucket list-type=1"),
        ("ListObjects", "GET /bucket"),
        ("GetObjectAcl", "GET /bucket/key acl&uploadId=u"),
        ("GetObjectAttributes", "GET /bucket/key attributes"),
    ] {
        assert_eq!(routed(line), served(expected), "{line}");
    }
}

/// A header an input requires is found by its name in any case, as RFC
/// 9110 section 5.1 matches a field's name: the model's lower-case name
/// and a client's capitals route alike.
#[test]
fn a_required_header_is_found_by_its_name_in_any_case() {
    for written in [
        "x-amz-copy-source",
        "X-Amz-Copy-Source",
        "X-AMZ-COPY-SOURCE",
    ] {
        assert_eq!(
            route(&head("PUT", "/bucket/key", [written]), Shape::Object, &[]),
            served("CopyObject"),
            "{written}"
        );
    }
}

/// A tag two rules share is told apart by the member one requires; two
/// tags a request carries go to the first rule by name; `x-id` chooses
/// among rules nothing else tells apart, and one that names no rule of the
/// path changes nothing.
#[test]
fn a_shared_tag_is_told_apart_by_its_member_and_x_id_breaks_the_rest() {
    for (expected, line) in [
        (
            Routed::Refused("GetBucketAnalyticsConfiguration"),
            "GET /bucket analytics&id=a",
        ),
        (
            Routed::Refused("ListBucketAnalyticsConfigurations"),
            "GET /bucket analytics",
        ),
        (served("GetObjectAcl"), "GET /bucket/key tagging&acl"),
        (served("ListBuckets"), "GET / x-id=ListBuckets"),
        (served("ListBuckets"), "GET / x-id=GetObject"),
        (served("GetObject"), "GET /bucket/key x-id=GetObject"),
        (
            served("ListBuckets"),
            "GET / x-id=ListDirectoryBuckets&x-id=ListDirectoryBuckets",
        ),
    ] {
        assert_eq!(routed(line), expected, "{line}");
    }
}

/// What no rule holds: a method S3 has none of, a path of no operation of
/// the method, a completion without its upload, a pattern's other value.
#[test]
fn a_request_no_rule_holds_is_unrouted() {
    for line in [
        "PATCH /bucket/key",
        "OPTIONS /bucket",
        "POST /bucket/key",
        "POST /bucket",
        "POST /",
        "PUT /",
        "POST /bucket/key select&select-type=1",
    ] {
        assert_eq!(routed(line), Routed::Unrouted, "{line}");
    }
}

/// The codes as AWS's table documents them (its oracle): a sample of
/// words and statuses, every code's word once and an identifier, every
/// status a redirect, a client's or a server's error.
#[test]
fn every_code_has_its_word_once_and_a_status_s3_answers_it_with() {
    for (code, word, status) in [
        (Code::AccessDenied, "AccessDenied", 403),
        (Code::NoSuchKey, "NoSuchKey", 404),
        (Code::NoSuchBucket, "NoSuchBucket", 404),
        (Code::SignatureDoesNotMatch, "SignatureDoesNotMatch", 403),
        (Code::NotImplemented, "NotImplemented", 501),
        (Code::MethodNotAllowed, "MethodNotAllowed", 405),
        (Code::SlowDown, "SlowDown", 503),
        (Code::PreconditionFailed, "PreconditionFailed", 412),
        (Code::InvalidRange, "InvalidRange", 416),
        (Code::DuplicateHeaderName, "DuplicateHeaderName", 400),
        (Code::TooManyTags, "TooManyTags", 400),
    ] {
        assert_eq!((code.word(), code.status()), (word, status));
    }
    let words: BTreeSet<&str> = Code::ALL.iter().map(|code| code.word()).collect();
    assert_eq!(words.len(), Code::ALL.len());
    for code in Code::ALL {
        assert!(
            code.word().bytes().all(|byte| byte.is_ascii_alphanumeric()),
            "{code:?}"
        );
        assert!((300..600).contains(&code.status()), "{code:?}");
    }
}

/// Every value of every enumeration is read back from its word, no two
/// values share one, and a word of none is refused (property over each
/// enumeration's whole domain).
/// Each value of `all`, the enumeration `name`, has a word of its own and
/// is read back from it; a word of none is refused, naming `name`.
fn reads_back<T>(name: &'static str, all: &[T], word: fn(T) -> &'static str)
where
    T: Copy + std::fmt::Debug + PartialEq + FromStr<Err = Unknown>,
{
    let words: BTreeSet<&str> = all.iter().map(|value| word(*value)).collect();
    assert_eq!(words.len(), all.len(), "{name}");
    for value in all {
        assert_eq!(T::from_str(word(*value)), Ok(*value), "{name}");
    }
    assert_eq!(
        T::from_str("no word of S3's"),
        Err(Unknown::of(name, "no word of S3's"))
    );
}

#[test]
fn every_value_of_every_enumeration_is_read_back_from_its_word() {
    reads_back(
        "AnnotationDirective",
        &AnnotationDirective::ALL,
        AnnotationDirective::word,
    );
    reads_back("ArchiveStatus", &ArchiveStatus::ALL, ArchiveStatus::word);
    reads_back(
        "BucketCannedACL",
        &BucketCannedACL::ALL,
        BucketCannedACL::word,
    );
    reads_back(
        "BucketLocationConstraint",
        &BucketLocationConstraint::ALL,
        BucketLocationConstraint::word,
    );
    reads_back(
        "BucketNamespace",
        &BucketNamespace::ALL,
        BucketNamespace::word,
    );
    reads_back("BucketType", &BucketType::ALL, BucketType::word);
    reads_back(
        "BucketVersioningStatus",
        &BucketVersioningStatus::ALL,
        BucketVersioningStatus::word,
    );
    reads_back(
        "ChecksumAlgorithm",
        &ChecksumAlgorithm::ALL,
        ChecksumAlgorithm::word,
    );
    reads_back("ChecksumMode", &ChecksumMode::ALL, ChecksumMode::word);
    reads_back("ChecksumType", &ChecksumType::ALL, ChecksumType::word);
    reads_back("DataRedundancy", &DataRedundancy::ALL, DataRedundancy::word);
    reads_back("EncodingType", &EncodingType::ALL, EncodingType::word);
    reads_back("LocationType", &LocationType::ALL, LocationType::word);
    reads_back(
        "MFADeleteStatus",
        &MFADeleteStatus::ALL,
        MFADeleteStatus::word,
    );
    reads_back(
        "MetadataDirective",
        &MetadataDirective::ALL,
        MetadataDirective::word,
    );
    reads_back(
        "ObjectAttributes",
        &ObjectAttributes::ALL,
        ObjectAttributes::word,
    );
    reads_back(
        "ObjectCannedACL",
        &ObjectCannedACL::ALL,
        ObjectCannedACL::word,
    );
    reads_back(
        "ObjectLockLegalHoldStatus",
        &ObjectLockLegalHoldStatus::ALL,
        ObjectLockLegalHoldStatus::word,
    );
    reads_back("ObjectLockMode", &ObjectLockMode::ALL, ObjectLockMode::word);
    reads_back(
        "ObjectOwnership",
        &ObjectOwnership::ALL,
        ObjectOwnership::word,
    );
    reads_back(
        "ObjectStorageClass",
        &ObjectStorageClass::ALL,
        ObjectStorageClass::word,
    );
    reads_back(
        "OptionalObjectAttributes",
        &OptionalObjectAttributes::ALL,
        OptionalObjectAttributes::word,
    );
    reads_back("Permission", &Permission::ALL, Permission::word);
    reads_back(
        "ReplicationStatus",
        &ReplicationStatus::ALL,
        ReplicationStatus::word,
    );
    reads_back("RequestCharged", &RequestCharged::ALL, RequestCharged::word);
    reads_back("RequestPayer", &RequestPayer::ALL, RequestPayer::word);
    reads_back(
        "ServerSideEncryption",
        &ServerSideEncryption::ALL,
        ServerSideEncryption::word,
    );
    reads_back("StorageClass", &StorageClass::ALL, StorageClass::word);
    reads_back(
        "TaggingDirective",
        &TaggingDirective::ALL,
        TaggingDirective::word,
    );
    reads_back("Type", &Type::ALL, Type::word);
}

/// The model's words, as S3 writes them: a sample, the oracle the model.
#[test]
fn a_value_is_written_with_the_model_s_word() {
    assert_eq!(
        StorageClass::from_str("GLACIER_IR"),
        Ok(StorageClass::GlacierIr)
    );
    assert_eq!(ServerSideEncryption::AwsKms.word(), "aws:kms");
    assert_eq!(ObjectCannedACL::PublicRead.word(), "public-read");
    assert_eq!(BucketLocationConstraint::EuCentral1.word(), "eu-central-1");
}

/// A word that is no value is refused with at most 64 of its characters,
/// whatever its length (boundary: none, 64, 65 and many more).
#[test]
fn a_refused_word_is_shown_abridged_to_64_characters() {
    for (length, shown) in [(0, 0), (64, 64), (65, 64), (10_000, 64)] {
        let word = "\u{e9}".repeat(length);
        let refused = StorageClass::from_str(&word).expect_err("no value");
        assert_eq!(refused.word.chars().count(), shown);
        assert_eq!(refused.shape, "StorageClass");
    }
    assert_eq!(
        Unknown::of("StorageClass", "COLD").to_string(),
        "\"COLD\" is no StorageClass S3 knows"
    );
}

/// The binding of `member` in `operation`'s input.
fn bound(operation: Operation, member: &str) -> Binding {
    *operation
        .bindings()
        .iter()
        .find(|binding| binding.member == member)
        .expect("a member of the operation")
}

/// Members as the API Reference's request syntax writes them (its
/// oracle): where each is carried, what it is, and whether the model
/// requires it, written as `Operation.Member location kind required`.
const DOCUMENTED_MEMBERS: [&str; 20] = [
    "GetObject.Bucket Label Text true",
    "GetObject.Key Label Text true",
    r#"GetObject.Range Header("range") Text false"#,
    r#"GetObject.IfMatch Header("if-match") Text false"#,
    r#"GetObject.PartNumber Query("partNumber") Integer false"#,
    r#"GetObject.ResponseContentType Query("response-content-type") Text false"#,
    "PutObject.Body Payload Blob false",
    r#"PutObject.Metadata Prefix("x-amz-meta-") Map false"#,
    r#"PutObject.ContentLength Header("content-length") Long false"#,
    r#"PutObject.StorageClass Header("x-amz-storage-class") Enumeration("StorageClass") false"#,
    r#"CopyObject.CopySource Header("x-amz-copy-source") Text true"#,
    r#"CopyObject.CopySourceIfModifiedSince Header("x-amz-copy-source-if-modified-since") Timestamp(HttpDate) false"#,
    r#"CompleteMultipartUpload.MultipartUpload Payload Structure("CompletedMultipartUpload") false"#,
    r#"CompleteMultipartUpload.UploadId Query("uploadId") Text true"#,
    r#"DeleteObjects.Delete Payload Structure("Delete") true"#,
    r#"PutObjectTagging.Tagging Payload Structure("Tagging") true"#,
    r#"PutObjectAcl.AccessControlPolicy Payload Structure("AccessControlPolicy") false"#,
    r#"GetObjectAttributes.ObjectAttributes Header("x-amz-object-attributes") List("ObjectAttributes") true"#,
    r#"CreateBucket.CreateBucketConfiguration Payload Structure("CreateBucketConfiguration") false"#,
    r#"ListObjectsV2.MaxKeys Query("max-keys") Integer false"#,
];

#[test]
fn a_served_operation_s_members_are_bound_as_s3_documents_them() {
    for line in DOCUMENTED_MEMBERS {
        let (name, expected) = line.split_once(' ').expect("a member and its binding");
        let (word, member) = name.split_once('.').expect("an operation and a member");
        let binding = bound(operation(word), member);
        let found = format!(
            "{:?} {:?} {}",
            binding.location, binding.kind, binding.required
        );
        assert_eq!(found, expected, "{name}");
    }
}

/// What roadmap M23.5 and S3 Q10 rule out is refused wherever a served
/// operation is given it -- versions, MFA delete, Object Lock, grants,
/// SSE-KMS, SSE-C, website redirects, directory buckets' appends and
/// conditions -- and what atomos serves is read (partition: one member of
/// each refusal, and members read beside them).
#[test]
fn what_atomos_does_not_offer_is_refused_wherever_it_is_given() {
    use Operation as O;
    for (operation, member) in [
        (O::GetObject, "VersionId"),
        (O::DeleteObjects, "MFA"),
        (O::PutObject, "ObjectLockMode"),
        (O::CreateBucket, "ObjectLockEnabledForBucket"),
        (O::DeleteObjects, "BypassGovernanceRetention"),
        (O::PutObject, "GrantRead"),
        (O::PutObjectAcl, "GrantFullControl"),
        (O::PutObject, "SSEKMSKeyId"),
        (O::CopyObject, "BucketKeyEnabled"),
        (O::GetObject, "SSECustomerKey"),
        (O::UploadPartCopy, "CopySourceSSECustomerKey"),
        (O::PutObject, "WebsiteRedirectLocation"),
        (O::PutObject, "WriteOffsetBytes"),
        (O::DeleteObject, "IfMatchLastModifiedTime"),
    ] {
        assert!(
            matches!(bound(operation, member).disposition, Disposition::Refused(why) if !why.is_empty()),
            "{operation:?}.{member}"
        );
    }
    for (operation, member) in [
        (O::PutObject, "IfNoneMatch"),
        (O::PutObject, "ServerSideEncryption"),
        (O::PutObject, "ACL"),
        (O::PutObject, "ChecksumSHA256"),
        (O::GetObject, "Range"),
    ] {
        assert_eq!(bound(operation, member).disposition, Disposition::Read);
    }
}

/// Properties of every served operation's bindings: no two members share
/// a place in the request, a header is named in lower case, a label is
/// the bucket or the key and required, and an operation binds the key
/// exactly where its documented request names an object.
#[test]
fn every_served_operation_binds_each_place_of_a_request_once() {
    for operation in Operation::ALL {
        let bindings = operation.bindings();
        let places: BTreeSet<String> = bindings
            .iter()
            .map(|binding| format!("{:?}", binding.location))
            .filter(|place| place != "Label")
            .collect();
        let labels = bindings
            .iter()
            .filter(|binding| binding.location == Location::Label)
            .count();
        assert_eq!(places.len() + labels, bindings.len(), "{operation:?}");
        for binding in bindings {
            if let Location::Header(name) | Location::Prefix(name) = binding.location {
                assert_eq!(name, name.to_ascii_lowercase(), "{operation:?}");
            }
            if binding.location == Location::Label {
                assert!(["Bucket", "Key"].contains(&binding.member) && binding.required);
            }
        }
        let keyed = bindings.iter().any(|binding| binding.member == "Key");
        let (_, line) = DOCUMENTED
            .iter()
            .find(|(word, _)| *word == operation.word())
            .expect("a documented request");
        assert_eq!(keyed, line.contains(" /bucket/key"), "{operation:?}");
    }
}

/// Every query parameter and header a rule of the catalogue names, and an
/// `x-id` of a served operation and of a refused one.
const VOCABULARY: [(&str, &str); 14] = [
    ("acl", ""),
    ("tagging", ""),
    ("uploads", ""),
    ("uploadId", "u"),
    ("partNumber", "1"),
    ("list-type", "2"),
    ("versioning", ""),
    ("analytics", ""),
    ("id", "a"),
    ("select", ""),
    ("select-type", "2"),
    ("delete", ""),
    ("x-id", "ListParts"),
    ("x-id", "ListDirectoryBuckets"),
];

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Metamorphic: a request's query read in any order goes where it
    /// goes in the order it was written -- the router reads the query as
    /// a set of parameters, never by where one stands.
    #[test]
    fn the_order_of_a_query_s_parameters_changes_nothing(
        chosen in proptest::sample::subsequence(VOCABULARY.to_vec(), 0..=VOCABULARY.len())
            .prop_flat_map(|chosen| (Just(chosen.clone()), Just(chosen).prop_shuffle())),
        method in proptest::sample::select(vec!["GET", "PUT", "POST", "DELETE", "HEAD"]),
        shape in proptest::sample::select(vec![Shape::Service, Shape::Bucket("bucket"), Shape::Object]),
        copied in proptest::bool::ANY,
    ) {
        let (written, shuffled) = chosen;
        let head = head(method, "/bucket/key", copied.then_some("x-amz-copy-source"));
        proptest::prop_assert_eq!(
            route(&head, shape, &written),
            route(&head, shape, &shuffled)
        );
    }
}
