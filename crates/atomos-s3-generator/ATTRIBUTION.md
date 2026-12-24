# Attribution

This crate, the generator of the S3 operations' Rust code that `atomos-s3`
checks in, is adopted from **s3s's generator**, `codegen/` of the s3s
repository (<https://github.com/s3s-project/s3s>) at commit
`81dccd0cef5784cb437f72ebc7ac5e773434571b` (`main` of 2026-12, after
release 0.17.0), restructured, trimmed to what atomos serves and held to
atomos's standard, as roadmap row M23.1 and decision 0348 record. s3s's
generator is no published crate (`s3s-codegen`, `publish = false`); the
files it was taken from are named below at that commit, and the code is
atomos's own, held to every rule of atomos's and compatible with nothing
upstream.

It is watched all the same, through s3s's row of `ci/adopted.tsv`
(decision 0348): `ci/adopted/s3s.sha256` holds the files of `codegen/src/`
named below as release 0.17.0's tag has them (commit `b21ba20`, the one
s3s's `.crate` was packaged from; `v2/smithy.rs` came after it, on `main`,
and is no file of that release), by their paths from s3s's crate in its
repository, `../../codegen/src/...`; `ci/adopted.py watch` reads them at
each later release's commit, so that a release that changes them is a
dated work item. `atomos-s3`'s `ATTRIBUTION.md`, the crate that row is
of, names them.

## Licence

s3s, its generator included, is licensed under the Apache License 2.0, as
is this crate; the licence's text is the workspace's own
(`LICENSES/Apache-2.0.txt`), and s3s's `LICENSE` differs from it only in
its appendix's example line, which reads `Copyright 2023-2026 The s3s
Authors`. s3s's `NOTICE`, word for word:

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

The crate as a whole is atomos's, under the workspace's Apache-2.0; the
code it generates says in its header that its notices are here.

## The inputs

`atomos-s3`'s `model/` holds the files the code is generated from, each
pinned by its SHA-256 in `model/pins.yaml`:

- `s3.json`: AWS's Smithy model of S3, from the AWS SDK for Rust at commit
  `db89911ca6d038dd370d843a515a813c1aa47e9d` (`aws-models/s3.json`),
  Apache-2.0, Copyright Amazon.com, Inc. or its affiliates -- the same file,
  byte for byte, as s3s's `data/s3.json` at the commit above.
- `s3_error_codes.json` and `s3_extra_error_codes.json`: S3's documented
  error codes, as s3s derived them from the AWS S3 API documentation, and
  the codes S3 answers without documenting them, from s3s's `data/` at the
  commit above.

## The files followed

Each upstream file of `codegen/src/`, and the atomos module that follows it:

- `v1/smithy.rs` and `v2/smithy.rs` -> `model`: the model read, its
  members in the document's order without `serde_json`'s
  `preserve_order`.
- `v1/ops.rs` (`collect_operations`, `PathPattern`, `collect_routes`,
  `required_headers`, `required_query_strings`) and `v1/fvr.rs` ->
  `catalogue`: each operation's rule as data, interpreted by `atomos-s3`'s
  `operation` module, where s3s generates a bit-parallel dispatch over the
  same conditions.
- `v1/error.rs` -> `codes`: the error codes from AWS's documented table
  alone, where s3s also reads the model's prose.
- `v1/dto.rs` (its enumerations) -> `enumerations`: a word the model does
  not name refused, where s3s keeps it as a value of its own.
- `v1/rust.rs` and `v1/utils.rs` -> `naming`; the writing and formatting of
  `v1/mod.rs` and `v1/postprocess.rs` -> `file` and `documentation`:
  tokens formatted by prettyplease, where s3s writes text and runs rustfmt.

Not taken: the generation of the operations' structures and their XML,
the operation trait, the access checks, the conversions to AWS's SDK, the
proxy, the MinIO model's patches, the STS model's reduction, the POST
object's synthetic operation (`v2/post_object.rs`, POST policy is refused,
roadmap M23.1) and the generated tests.
