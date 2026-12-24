# Attribution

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
`x-amz-*` header refused). No release carries them yet; `ci/adopted.tsv`
records the release the code follows, and a later one that changes a file
named below is a dated work item until it is read.

The code is atomos's own: held to every rule of atomos's, compatible with
nothing upstream, offered back nowhere. Upstream is watched all the same:
the CI driver (`cargo xtask adopted`) fails the `deps` stage where an
advisory names a version followed, and `ci/adopted.py watch` makes a newer
release a dated work item (decision 0125 §6).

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
`atomos-s3-generator` (`cargo xtask generate s3`), each byte for byte as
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

## What was taken, file by file

Each upstream file the crate follows, and the atomos module that follows
it.

From s3s 0.17.0:

- `src/ops/signature.rs` -> `signature` (the verification of a request
  head): rewritten without configuration -- SigV2, POST policy, an
  unsigned `host` and an allow-list of unsigned `x-amz-*` headers are
  refused, never switched -- and with main's refusals taken in.
- `src/crypto.rs` -> `signature`'s signing key and signature: OpenSSL's
  HMAC and constant-time comparison through `atomos-cryptography` in place
  of RustCrypto's and `subtle`'s.
- `src/stream/upload_stream.rs` -> `signature`'s digest check: a value fed
  bytes, asked once at the end.
- `src/stream/aws_chunked_stream.rs` -> `chunked`: rewritten as a push
  decoder with no asynchronous type, after main's `s3s-chunked` crate.
- `src/dto/range.rs` and `src/http/de.rs` (its reading of `Range`) ->
  `range`.
- `src/dto/etag.rs` -> `etag`.
- `src/path.rs` and `src/host.rs` -> `address`: the path split before it
  is decoded, the key decoded once.
- `src/xml/de.rs` and `src/xml/generated.rs` (the readers of the five
  bodies atomos reads) -> `bodies`, on `atomos-xml`, the one XML reader.

From s3s-sigv4 0.17.0:

- `src/amz_date.rs` -> `signature`'s date.
- `src/authorization.rs` -> `signature`'s credential and `Authorization`
  header.
- `src/presigned_url.rs` -> `signature`'s presigned URL.
- `src/amz_content_sha256.rs` -> `signature`'s payload.
- `src/methods.rs` -> `signature`'s canonical request and string to sign.
- `src/crypto.rs` -> `signature`'s signing key.

From s3s-rfc2047 0.17.0:

- `src/lib.rs` -> `encoded_words`.

From s3s's repository beside its crate, at release 0.17.0's tag (`b21ba20`,
the commit s3s's `.crate` was packaged from): the generator, `codegen/`,
which is no published crate. `atomos-s3-generator` follows it, and writes
this crate's `operation` module; the files are named here, by their paths
from s3s's crate (`crates/s3s`) in its repository, because s3s's row of
`ci/adopted.tsv` -- this crate's -- watches them (decision 0348), and the
generator's own `ATTRIBUTION.md` says what of each it took:

- `../../codegen/src/v1/smithy.rs` -> the generator's `model`.
- `../../codegen/src/v1/ops.rs` and `../../codegen/src/v1/fvr.rs` -> its
  `catalogue`, and this crate's `operation` router.
- `../../codegen/src/v1/error.rs` -> its `codes`.
- `../../codegen/src/v1/dto.rs` -> its `enumerations`.
- `../../codegen/src/v1/rust.rs` and `../../codegen/src/v1/utils.rs` -> its
  `naming`.
- `../../codegen/src/v1/mod.rs` and `../../codegen/src/v1/postprocess.rs`
  -> its `file` and `documentation`.

What s3s has beyond these -- its service, its asynchronous body and
router, its DTOs, its XML writer, its SigV2 and POST policy, its
checksums, its `S3` trait -- is not taken here. The operations come from
`atomos-s3-generator`, which reads AWS's model; the service layer is
roadmap M23.1's second part.
