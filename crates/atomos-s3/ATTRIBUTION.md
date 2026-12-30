# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| s3s | crates.io | 0.17.0 | 0.17.0 | Apache-2.0 |
| s3s-sigv4 | crates.io | 0.17.0 | 0.17.0 | Apache-2.0 |
| s3s-rfc2047 | crates.io | 0.17.0 | 0.17.0 | Apache-2.0 |

This crate, the S3 protocol as atomos serves it, is adopted code: **s3s**
0.17.0 with its crates **s3s-sigv4** 0.17.0 and **s3s-rfc2047** 0.17.0 by
the s3s Authors (repository <https://github.com/s3s-project/s3s>,
crates.io's `s3s-0.17.0.crate`, SHA-256
`030a43692a1fd97bbd2c594eeaad8f5c1e452a9d29ad6a3eebce1650937c4a77`,
`s3s-sigv4-0.17.0.crate`, SHA-256
`330996b9a24804b3df4ad37e62e7817968857d99cf6029c21512b6b64b97f645`, and
`s3s-rfc2047-0.17.0.crate`, SHA-256
`918b207c39474baef4774355100e712dfea46020e3289ddd5b4bc6e21927b826`), taken
in, restructured and held to atomos's rules, as decision 0348 and roadmap
row M23.1 record. Beyond the release, the fixes of s3s's `main` at commit
`81dccd0` that touch what this crate keeps were read and taken in as
atomos's own code -- among them #895 (the signed chunk's buffer bounded),
#905 (`host` signed), #906 (a presigned URL's validity bounded), #923 and
#924 (a presigned request's payload line), #934 (a repeated
`Authorization` refused, never served anonymously), #942 (a repeated
`Host`), #946 (entity tag lists), #953 and #955 (the unsigned trailer form,
the completion chunk required) -- and GHSA-94jf-pgr5-43m6 (an unsigned
`x-amz-*` header refused). No release carries them yet; the crate's
manifest declares the release the code follows, in its
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/s3s.sha256`, `ci/adopted/s3s-sigv4.sha256` and
`ci/adopted/s3s-rfc2047.sha256`, and stage 1's conformance rule
C-ORIGIN-1 holds them equal; a later release that changes a file named
below is a dated work item until it is read.

The code is atomos's own: held to every rule of atomos's, compatible with
nothing upstream, offered back nowhere. Upstream is watched all the same:
the CI driver (`cargo xtask __adopted`) fails the `deps` stage where an
advisory names a version followed, and the upstream watch
(`upstream-watch`) makes a newer release a dated work item (decision 0125
§6).

## Licence

s3s, s3s-sigv4 and s3s-rfc2047 are licensed under the **Apache License,
Version 2.0**, atomos's own licence (the text is in
`LICENSES/Apache-2.0.txt`). The s3s project's `NOTICE`, word for word and
whole, the same at release 0.17.0's tag (`b21ba20`) and at `81dccd0`:

    s3s
    Copyright 2023-2026 The s3s Authors

    This product includes software developed by the s3s project,
    licensed under the Apache License, Version 2.0.

    --------------------------------------------------------------------------------

    This product redistributes portions of the AWS SDK for Rust
    (https://github.com/awslabs/aws-sdk-rust), licensed under the
    Apache License, Version 2.0.

    Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

      - data/s3.json
      - data/sts.json

    This product includes data derived from the AWS S3 API documentation
    (https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html):

      - data/s3_error_codes.json

Of these, this crate carries `data/s3.json` (as `model/s3.json`) and
`data/s3_error_codes.json` (as `model/s3_error_codes.json`); `data/sts.json`
is not taken.

Every source file that follows one of s3s's says so in its header, and
says what it changed. The changes are atomos's, licensed Apache-2.0.

## The model

`model/` holds the files the `operation` module is generated from, by
`atomos-s3-generator` (`cargo xtask build generated s3`), each byte for byte as
it was published and pinned by its SHA-256 and its address in
`model/pins.yaml`:

- `model/s3.json`: AWS's Smithy model of S3, from the **AWS SDK for Rust**
  (<https://github.com/awslabs/aws-sdk-rust>) at commit
  `db89911ca6d038dd370d843a515a813c1aa47e9d`, `aws-models/s3.json` -- the
  same file, byte for byte, as s3s's `data/s3.json` at `81dccd0`.
  Apache License 2.0, **Copyright Amazon.com, Inc. or its affiliates. All
  Rights Reserved.**
- `model/s3_error_codes.json`: S3's documented error codes, as s3s derived
  them from the **AWS S3 API documentation**
  (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_Error.html>), s3s's
  `data/s3_error_codes.json` at `81dccd0`; data derived from Amazon's
  documentation, under s3s's Apache License 2.0 and its `NOTICE` above.
- `model/s3_extra_error_codes.json`: the codes S3 answers without
  documenting them, as the s3s Authors listed them, s3s's
  `data/s3_extra_error_codes.json` at `81dccd0`, Apache License 2.0,
  Copyright 2023-2026 The s3s Authors.

The code generated from them, `src/operation/{bindings,catalogue,codes,enumerations}.rs`,
says in its header where it comes from; one description of
`s3_error_codes.json` is amended in `model/pins.yaml`, with why, and the
file itself is kept as published.

## Files

Each file of the crate, and the upstream file it follows or that it is
atomos's own.

- `s3s:src/host.rs` -> `src/address.rs` -- the host's bucket, the path split before it is decoded and the key decoded once
- `s3s:src/path.rs` -> `src/address.rs` -- the bucket's name and the key
- `s3s:src/xml/generated.rs` -> `src/bodies/access_control_policy.rs` -- the reader of `AccessControlPolicy`, `Owner`, `Grant` and `Grantee`, held to the two canned ACLs atomos keeps
- `s3s:src/xml/generated.rs` -> `src/bodies/bucket_configuration.rs` -- the reader of `CreateBucketConfiguration`
- `s3s:src/xml/generated.rs` -> `src/bodies/completion.rs` -- the reader of `CompleteMultipartUpload` and its parts
- `s3s:src/xml/generated.rs` -> `src/bodies/deletion.rs` -- the reader of `Delete` and `ObjectIdentifier`
- `s3s:src/xml/de.rs` -> `src/bodies/mod.rs` -- the reading of a body, on `atomos-xml`, the one XML reader
- `s3s:src/xml/generated.rs` -> `src/bodies/mod.rs` -- the five shapes atomos reads, an unknown or unserved one refused
- `s3s:src/xml/generated.rs` -> `src/bodies/tagging.rs` -- the reader of `Tagging`, `TagSet` and `Tag`, bounded by S3's own bounds
- `s3s:src/stream/aws_chunked_stream.rs` -> `src/chunked/chain.rs` -- its signing context, rewritten after main 81dccd0's `s3s-chunked/src/sign.rs`
- `s3s:src/stream/aws_chunked_stream.rs` -> `src/chunked/line.rs` -- its size line, rewritten after main 81dccd0's `s3s-chunked/src/meta.rs`
- `s3s:src/stream/aws_chunked_stream.rs` -> `src/chunked/mod.rs` -- rewritten as a push decoder with no asynchronous type, after main 81dccd0's `s3s-chunked`
- own -> `src/chunked/tests.rs` -- the decoder's tests, AWS's documented examples as known answers
- own -> `src/chunked/trailer.rs` -- after main 81dccd0's `s3s-chunked/src/trailer.rs`, which no release carries
- `s3s-rfc2047:src/lib.rs` -> `src/encoded_words.rs` -- the encoded words of a header's value
- `s3s:src/dto/etag.rs` -> `src/etag.rs` -- entity tags and their lists, with main 81dccd0's #946
- own -> `src/lib.rs` -- the crate's root
- own -> `src/operation/bindings.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/catalogue.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/codes.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/enumerations.rs` -- generated by `atomos-s3-generator` from `model/`
- own -> `src/operation/mod.rs` -- the choice among the catalogue's rules, written by hand as the router s3s's generator writes makes it (`codegen/src/v1/fvr.rs`, which `atomos-s3-generator` follows)
- own -> `src/operation/tests.rs` -- the operations' tests
- `s3s:src/dto/range.rs` -> `src/range.rs` -- a range and the answer to it
- `s3s:src/http/de.rs` -> `src/range.rs` -- its reading of `Range`, as main 81dccd0 reads it for a GET
- `s3s-sigv4:src/authorization.rs` -> `src/signature/authorization.rs` -- the `Authorization` header, each part read by its own reader
- `s3s-sigv4:src/methods.rs` -> `src/signature/canonical.rs` -- the canonical request and the string to sign
- `s3s-sigv4:src/authorization.rs` -> `src/signature/credential.rs` -- `CredentialV4`
- `s3s-sigv4:src/amz_date.rs` -> `src/signature/date.rs` -- the date, without its nom grammar
- `s3s:src/crypto.rs` -> `src/signature/key.rs` -- the signing parts, on OpenSSL's HMAC and constant-time comparison through `atomos-cryptography`
- `s3s-sigv4:src/crypto.rs` -> `src/signature/key.rs` -- the signing key, the HMAC-SHA-256 chain
- `s3s:src/ops/signature.rs` -> `src/signature/mod.rs` -- the verification of a request head, rewritten without configuration and with main 81dccd0's refusals taken in
- `s3s-sigv4:src/amz_content_sha256.rs` -> `src/signature/payload.rs` -- the payload's digest as `SigV4` writes it
- `s3s:src/stream/upload_stream.rs` -> `src/signature/payload.rs` -- the digest a body is checked against at its end, a value fed bytes and asked once
- `s3s-sigv4:src/presigned_url.rs` -> `src/signature/presigned.rs` -- the presigned URL, its validity bounded to a week as main 81dccd0 bounds it
- own -> `src/signature/tests.rs` -- the signature's tests, AWS's documented examples as known answers

s3s's generator, `codegen/` beside s3s's crate in its repository at
release 0.17.0's tag (`b21ba20`, the commit s3s's `.crate` was packaged
from), is no published crate. `atomos-s3-generator` follows it and writes
this crate's `operation` module; its `ATTRIBUTION.md` lists the files of
`codegen/src/v1/` it follows, by their paths from s3s's crate
(`crates/s3s`) in its repository, `../../codegen/src/v1/...`, which
`ci/adopted/s3s.sha256` keeps with this crate's.

## Not taken

What of its upstreams the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/<upstream>.units`,
the files and directories of each crate's `src/`). The service layer is
roadmap M23.1's second part.

- `s3s:src/access/` -- the access hooks a service is asked through; atomos decides access in its own service, not by a trait's callbacks
- `s3s:src/auth/` -- the secret-key store and the `S3Auth` trait; the signature is checked by `signature`, the key given by its caller
- `s3s:src/checksum.rs` -- the object checksums' computation, which belongs to the service that stores the object
- `s3s:src/config.rs` -- the service's configuration; what s3s let a service switch off is refused here, never switched
- `s3s:src/error/` -- s3s's error type and its generated codes; the codes are generated by `atomos-s3-generator` (`operation`), each refusal typed
- `s3s:src/header/` -- the generated header names, which the operations' bindings carry
- `s3s:src/lib.rs` -- the crate's root and its re-exports; the crate's root is atomos's own
- `s3s:src/post_policy.rs` -- POST policy, which atomos refuses (SigV2 and browser uploads are not served)
- `s3s:src/protocol.rs` -- the HTTP request and response types of s3s's asynchronous service
- `s3s:src/region.rs` -- the typed region; the region is the credential's scope (`signature`) and the bucket's configuration (`bodies`)
- `s3s:src/route.rs` -- custom routes beside S3's, which atomos does not serve
- `s3s:src/s3_op.rs` -- the operation's name handed to s3s's hooks; the operations are `operation`'s, generated
- `s3s:src/s3_trait.rs` -- the generated `S3` trait of every operation; the operations served are the service layer's
- `s3s:src/service.rs` -- the service and its builder, roadmap M23.1's second part
- `s3s:src/time.rs` -- a clock wrapper; the time a request is judged at is its caller's
- `s3s:src/utils/` -- s3s's helpers for formatting, parsing and hashing; each is written where it is used, the hashes `atomos-cryptography`'s
- `s3s:src/validation.rs` -- a pluggable validator of bucket names; a bucket's name is read by one reader (`address`)
- `s3s-sigv4:src/lib.rs` -- the crate's root and its re-exports
- `s3s-sigv4:src/parser.rs` -- the digit readers of its nom grammars, which `signature`'s readers replace
- `s3s-sigv4:src/post_signature.rs` -- the POST policy's signature, which atomos refuses
